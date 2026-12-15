package room

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/ack"
)

const (
	// SyncPushInterval is the delay between post sync rounds.
	// Firmware: SYNC_PUSH_INTERVAL = 1200ms.
	SyncPushInterval = 1200 * time.Millisecond

	// SyncIdleInterval is the faster poll interval when no posts are pushed.
	// Firmware: SYNC_PUSH_INTERVAL / 8 = 150ms.
	SyncIdleInterval = 150 * time.Millisecond

	// PostSyncDelay is the minimum age a post must have before being pushed.
	// Firmware: POST_SYNC_DELAY_SECS = 6 seconds.
	PostSyncDelay uint32 = 6

	// MaxPushFailures is the maximum consecutive push failures before
	// skipping a client. Firmware: 3.
	MaxPushFailures = 3

	// PushNotifyDelay holds pushes back after a login or a new post, giving
	// the login response or the post's ACK time to arrive first.
	// Firmware: PUSH_NOTIFY_DELAY_MILLIS.
	PushNotifyDelay = 2 * time.Second

	// Firmware's wait for a pushed post's ACK: PUSH_ACK_TIMEOUT_FLOOD when
	// flooded, else PUSH_TIMEOUT_BASE + PUSH_ACK_TIMEOUT_FACTOR per hop + 1.
	pushACKTimeoutFlood  = 12 * time.Second
	pushTimeoutBase      = 4 * time.Second
	pushACKTimeoutFactor = 2 * time.Second
)

// holdPush delays the next push by PushNotifyDelay.
func (s *Server) holdPush() {
	s.mu.Lock()
	s.nextPush = s.nowFn().Add(PushNotifyDelay)
	s.mu.Unlock()
}

// clearPendingAck stops waiting for the client's pushed post to be ACKed, so
// the next push can go out. A late ACK for it is then ignored.
func (s *Server) clearPendingAck(client *ClientInfo) {
	if client.PendingAck != 0 && s.cfg.ACKTracker != nil {
		s.cfg.ACKTracker.Cancel(client.PendingAck)
	}
	client.PendingAck = 0
}

// runSyncLoop runs the post sync loop until the context is cancelled.
func (s *Server) runSyncLoop(ctx context.Context) {
	timer := time.NewTimer(SyncPushInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			pushed := s.syncOnce()
			if pushed {
				timer.Reset(SyncPushInterval)
			} else {
				timer.Reset(SyncIdleInterval)
			}
		}
	}
}

// syncOnce performs one round of the sync loop: picks the next client and
// pushes the oldest unseen post. Returns true if a post was pushed.
func (s *Server) syncOnce() bool {
	clientCount := s.cfg.Clients.Count()
	if clientCount == 0 {
		return false
	}

	s.mu.Lock()
	if s.nowFn().Before(s.nextPush) {
		s.mu.Unlock()
		return false
	}
	idx := s.nextClientIdx
	s.nextClientIdx = (s.nextClientIdx + 1) % clientCount
	s.mu.Unlock()

	// Get client at this index
	var client *ClientInfo
	i := 0
	s.cfg.Clients.ForEach(func(c *ClientInfo) bool {
		if i == idx {
			client = c
			return false
		}
		i++
		return true
	})

	if client == nil {
		return false
	}

	// Skip a client still waiting on a pushed post's ACK, or one not yet heard
	// from since a restart.
	if client.PendingAck != 0 || client.LastActivity == 0 {
		return false
	}
	if client.PushFailures >= MaxPushFailures {
		return false
	}

	// Find the oldest unsynced post for this client
	nowTS := s.cfg.Clock.GetCurrentTime()
	posts := s.cfg.Posts.GetPostsSince(client.SyncSince)

	for _, post := range posts {
		// Post must be old enough
		if nowTS < post.Timestamp+PostSyncDelay {
			continue
		}
		// Don't push a client's own posts back to them
		if post.SenderID == client.ID {
			continue
		}

		s.pushPostToClient(client, post)
		return true
	}

	return false
}

// unsyncedCount returns how many stored posts are newer than the client's sync
// point and not authored by the client (firmware getUnsyncedCount). The result
// is clamped to a single byte for the keep-alive ACK.
func (s *Server) unsyncedCount(client *ClientInfo) uint8 {
	count := 0
	for _, p := range s.cfg.Posts.GetPostsSince(client.SyncSince) {
		if p.SenderID != client.ID {
			count++
		}
	}
	if count > 255 {
		count = 255
	}
	return uint8(count)
}

// pushPostToClient sends a post to a client and tracks the expected ACK.
func (s *Server) pushPostToClient(client *ClientInfo, post *PostInfo) {
	if len(post.Content) == 0 {
		return
	}

	// The stored content is the plain post body; extract the text so it can be
	// re-framed as a signed message carrying the author's identity.
	stored, err := codec.ParseTxtMsgContent(post.Content)
	if err != nil {
		s.log.Debug("failed to parse stored post", "peer", client.ID.String(), "error", err)
		return
	}

	// Build a SIGNED_PLAIN payload carrying the original author's 4-byte pubkey
	// prefix and the post's original timestamp, so the recipient can attribute it
	// (firmware pushPostToClient). The random attempt byte keeps the packet hash
	// unique across retransmissions.
	var rnd [1]byte
	_, _ = rand.Read(rnd[:])
	payload := codec.BuildTxtMsgContent(post.Timestamp, codec.TxtTypeSigned, rnd[0]&0x03, stored.Message, post.SenderID[:4])

	// Expected ACK: signed messages are keyed by the recipient's pubkey, hashed
	// over the full signed payload.
	ackHash := crypto.ComputeAckHash(payload, client.ID[:])

	clientID := client.ID
	postTimestamp := post.Timestamp
	client.PendingAck = ackHash
	client.PushPostTimestamp = postTimestamp
	if s.cfg.ACKTracker != nil {
		s.cfg.ACKTracker.Track(ackHash, ack.PendingACK{
			Peer:    clientID,
			Timeout: s.pushACKTimeout(clientID),
			OnACK: func() {
				if c := s.cfg.Clients.GetClient(clientID); c != nil && c.PendingAck == ackHash {
					c.PendingAck = 0
					c.PushFailures = 0
					c.SyncSince = postTimestamp
				}
			},
			OnTimeout: func() {
				if c := s.cfg.Clients.GetClient(clientID); c != nil && c.PendingAck == ackHash {
					c.PendingAck = 0
					c.PushFailures++
				}
			},
		})
	}

	if s.sender == nil {
		s.log.Warn("no sender configured, cannot push post", "peer", client.ID.String())
		return
	}
	if err := s.sender.SendToContact(client.ID, codec.PayloadTypeTxtMsg, payload); err != nil {
		s.log.Debug("failed to push post", "peer", client.ID.String(), "error", err)
		s.clearPendingAck(client)
		return
	}

	if s.cfg.PostCounter != nil {
		s.cfg.PostCounter.IncrementPostPush()
	}

	s.log.Debug("pushed post to client",
		"peer", client.ID.String(),
		"post_ts", postTimestamp)
}

// pushACKTimeout is how long to wait for a pushed post's ACK, by the route the
// push takes to the client.
func (s *Server) pushACKTimeout(id core.MeshCoreID) time.Duration {
	if s.cfg.Contacts == nil {
		return pushACKTimeoutFlood
	}
	ct := s.cfg.Contacts.GetByPubKey(id)
	if ct == nil || !ct.HasDirectPath() {
		return pushACKTimeoutFlood
	}
	hops := time.Duration(ct.OutPathLen & 63)
	return pushTimeoutBase + pushACKTimeoutFactor*(hops+1)
}
