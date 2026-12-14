package room

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
)

// syncPeers makes the contact store hold exactly the room's clients. Firmware's
// room server looks peers up in its ACL (searchPeersByHash), so only logged-in
// clients can send it addressed packets, and adverts never crowd them out.
func (s *Server) syncPeers() {
	if s.cfg.Contacts == nil || s.cfg.Clients == nil || s.cfg.Clock == nil {
		return
	}
	var stale []core.MeshCoreID
	s.cfg.Contacts.ForEach(func(ct *contact.ContactInfo) bool {
		if s.cfg.Clients.GetClient(ct.ID) == nil {
			stale = append(stale, ct.ID)
		}
		return true
	})
	for _, id := range stale {
		_ = s.cfg.Contacts.RemoveContact(id)
	}

	nowTS := s.cfg.Clock.GetCurrentTime()
	s.cfg.Clients.ForEach(func(c *ClientInfo) bool {
		if s.cfg.Contacts.GetByPubKey(c.ID) == nil {
			if _, err := s.cfg.Contacts.AddContact(&contact.ContactInfo{
				ID:         c.ID,
				OutPathLen: contact.PathUnknown,
				LastMod:    nowTS,
			}); err != nil {
				s.log.Warn("failed to add client as peer", "peer", c.ID.String(), "error", err)
			}
		}
		return true
	})
}

// HandleLogin processes a login attempt from a decrypted AnonRequestReceived
// event.
func (s *Server) HandleLogin(evt *event.AnonRequestReceived) {
	if len(evt.Plaintext) < loginDataMinSize {
		s.log.Debug("anon req too short", "len", len(evt.Plaintext))
		return
	}

	senderTimestamp := binary.LittleEndian.Uint32(evt.Plaintext[0:4])
	senderSyncSince := binary.LittleEndian.Uint32(evt.Plaintext[4:8])
	password := extractNullTerminated(evt.Plaintext[8:])

	senderID := evt.From

	existingClient := s.cfg.Clients.GetClient(senderID)

	perm := s.resolvePermissions(existingClient, password)
	if perm < 0 {
		s.log.Debug("login rejected (no matching password)", "peer", senderID.String())
		return
	}

	var client *ClientInfo
	var err error
	if existingClient != nil {
		if senderTimestamp <= existingClient.LastTimestamp {
			s.log.Debug("login replay", "peer", senderID.String())
			return
		}
		client = existingClient
	} else {
		client, err = s.cfg.Clients.AddClient(&ClientInfo{
			Client: acl.Client{ID: senderID},
		})
		if err != nil {
			s.log.Warn("failed to add client", "error", err)
			return
		}
	}

	nowTS := s.cfg.Clock.GetCurrentTime()
	client.LastTimestamp = senderTimestamp
	client.SyncSince = senderSyncSince
	client.PushFailures = 0
	client.LastActivity = nowTS
	client.Permissions = uint8(perm)
	// Stores persist on Add/Update, and the Add above saw none of these fields.
	if err := s.cfg.Clients.UpdateClient(client); err != nil {
		s.log.Warn("failed to update client", "error", err)
	}

	// The login may have evicted another client, so resync rather than just add.
	s.syncPeers()

	// A flood-routed login means any stored direct path may be stale (the client
	// moved or lost the route). Reset it so the path is rediscovered, matching
	// firmware, which sets out_path_len to UNKNOWN on a flood login.
	if evt.Reply.HasFloodPath() {
		if ct := s.cfg.Contacts.GetByPubKey(senderID); ct != nil {
			ct.OutPathLen = contact.PathUnknown
		}
	}

	s.log.Info("client logged in",
		"peer", senderID.String(),
		"perms", perm,
		"sync_since", senderSyncSince)

	// Build and send login response
	s.sendLoginResponseEvent(evt.Reply, senderID, uint8(perm), nowTS)
}

// sendLoginResponseEvent sends a login OK response using the event-based sender.
func (s *Server) sendLoginResponseEvent(reply event.ReplyContext, recipientID core.MeshCoreID, perms uint8, nowTS uint32) {
	resp := make([]byte, loginResponseSize)
	binary.LittleEndian.PutUint32(resp[0:4], nowTS)
	resp[4] = codec.RespServerLoginOK
	resp[5] = 0

	switch perms & codec.PermACLRoleMask {
	case codec.PermACLAdmin:
		resp[6] = 1
	case codec.PermACLGuest, codec.PermACLReadOnly:
		resp[6] = 2
	default:
		resp[6] = 0
	}

	resp[7] = perms
	// Random blob so retransmitted login responses have distinct packet hashes.
	_, _ = rand.Read(resp[8:12])
	resp[12] = FirmwareVersion

	if s.sender != nil {
		if err := s.sender.SendReply(reply, recipientID, codec.PayloadTypeResponse, resp); err != nil {
			s.log.Warn("failed to send login response", "error", err)
		}
	}
	s.log.Debug("sent login response", "peer", recipientID.String())
}

// HandleTextMessage processes a decrypted text message event from a client.
func (s *Server) HandleTextMessage(evt *event.TextMessageReceived) {
	senderID := evt.From

	client := s.cfg.Clients.GetClient(senderID)
	if client == nil {
		s.log.Debug("addressed from non-client", "peer", senderID.String())
		return
	}

	if s.echo.Matches(codec.BuildTxtMsgContent(evt.Timestamp, evt.TxtType, evt.Attempt, evt.Message, nil)) {
		s.log.Debug("text is our own CLI reply, dropping", "peer", senderID.String())
		return
	}

	nowTS := s.cfg.Clock.GetCurrentTime()
	client.LastActivity = nowTS

	// Replay/retry check. A message whose sender timestamp is not greater than
	// the last one seen from this client is a retransmission (or an old replay);
	// the ACK was already sent by BaseNode, so just skip reprocessing. Mirrors
	// the firmware's sender_timestamp vs last_timestamp gate.
	if evt.Timestamp <= client.LastTimestamp {
		s.log.Debug("txt replay", "peer", senderID.String(), "ts", evt.Timestamp)
		return
	}
	client.LastTimestamp = evt.Timestamp
	client.PushFailures = 0

	switch evt.TxtType {
	case codec.TxtTypePlain:
		if !client.CanWrite() {
			if client.IsGuest() {
				return
			}
		}

		// Store the post
		postNowTS := s.cfg.Clock.GetCurrentTimeUnique()
		// Build content for ACK hash computation and storage.
		// The event carries the message string; we reconstruct the content
		// for storage using the same format the firmware expects.
		content := codec.BuildTxtMsgContent(postNowTS, codec.TxtTypePlain, 0, evt.Message, nil)
		ackData := codec.TrimTxtMsgContent(content, &codec.TxtMsgContent{
			TxtType: codec.TxtTypePlain,
			Message: evt.Message,
		})

		_ = s.cfg.Posts.AddPost(&PostInfo{
			Timestamp: postNowTS,
			SenderID:  senderID,
			Content:   ackData,
		})
		if s.cfg.PostCounter != nil {
			s.cfg.PostCounter.IncrementPosted()
		}

		s.log.Debug("post stored",
			"sender", senderID.String(),
			"timestamp", postNowTS)

		// Note: ACK is already sent by BaseNode's auto-ACK for TxtTypePlain.
		// The room server does NOT need to send ACK separately.

	case codec.TxtTypeCLI, codec.TxtTypeCLICommand:
		if !client.IsAdmin() {
			return
		}
		s.handleCLICommandEvent(evt.Reply, senderID, evt.Message, evt.Timestamp)
	}
}

// handleCLICommandEvent processes a CLI command and sends the reply via the event-based sender.
func (s *Server) handleCLICommandEvent(reply event.ReplyContext, senderID core.MeshCoreID, cmd string, cmdTS uint32) {
	// Strip optional companion radio prefix
	prefix := ""
	if len(cmd) > 4 && cmd[2] == '|' {
		prefix = cmd[:3]
		cmd = cmd[3:]
	}

	s.log.Debug("cli command",
		"peer", senderID.String(),
		"cmd", cmd)

	replyText := s.executeCLI(cmd)
	if replyText == "" {
		return
	}

	nowTS := cli.ReplyTimestamp(s.cfg.Clock.GetCurrentTimeUnique(), cmdTS)
	content := codec.BuildTxtMsgContent(nowTS, codec.TxtTypeCLI, 0, prefix+replyText, nil)
	s.echo.Note(content)
	// Firmware's room server answers CLI with the plain response delay; only the
	// repeater uses the longer cli.ReplyDelay.
	reply.Delay = router.ServerResponseDelay

	if s.sender != nil {
		if err := s.sender.SendReply(reply, senderID, codec.PayloadTypeTxtMsg, content); err != nil {
			s.log.Warn("failed to send CLI reply", "error", err)
		}
	}
}

// HandleRequest processes a decrypted request event from a client.
// This is the event-based equivalent of handleRequest.
func (s *Server) HandleRequest(evt *event.RequestReceived) {
	senderID := evt.From

	client := s.cfg.Clients.GetClient(senderID)
	if client == nil {
		s.log.Debug("request from non-client", "peer", senderID.String())
		return
	}
	// Unlike the repeater, firmware's room server accepts an equal timestamp.
	if evt.Tag < client.LastReqTimestamp {
		s.log.Debug("request replay", "peer", senderID.String(), "ts", evt.Tag)
		return
	}
	client.LastReqTimestamp = evt.Tag

	nowTS := s.cfg.Clock.GetCurrentTime()
	client.LastActivity = nowTS

	tag := evt.Tag

	switch evt.RequestType {
	case codec.ReqTypeKeepalive:
		s.log.Debug("keepalive", "peer", senderID.String())

		// Firmware only answers keep-alives over a direct path (the response
		// goes back on the client's known out_path).
		if !evt.Reply.HasDirectPath() {
			s.log.Debug("keepalive without direct path, not responding", "peer", senderID.String())
			return
		}

		// Optional forceSince: the last post timestamp the client already has.
		// Firmware reads 4 bytes (zero-filled when absent) and, when non-zero,
		// force-advances the client's sync point.
		var forceSinceBytes [4]byte
		if len(evt.RequestData) >= 4 {
			copy(forceSinceBytes[:], evt.RequestData[:4])
		}
		if fs := binary.LittleEndian.Uint32(forceSinceBytes[:]); fs > 0 {
			client.SyncSince = fs
		}
		client.PushFailures = 0

		// ACK hash over timestamp(4) + type(1) + forceSince(4), keyed by the
		// client's pubkey. This must match what firmware hashes (data[0:9]).
		ackContent := codec.BuildRequestContent(tag, codec.ReqTypeKeepalive, forceSinceBytes[:])
		ackHash := crypto.ComputeAckHash(ackContent, senderID[:])

		// Append the unsynced-post count byte (firmware getUnsyncedCount).
		payload := append(codec.BuildAckPayload(ackHash), s.unsyncedCount(client))
		if s.sender != nil {
			s.sender.SendACKPayload(senderID, payload)
		}

	case codec.ReqTypeGetStats:
		s.log.Debug("get_status", "peer", senderID.String())
		s.handleGetStatusEvent(evt.Reply, tag, senderID)

	case codec.ReqTypeGetTelemetry:
		s.log.Debug("get_telemetry", "peer", senderID.String())
		s.handleGetTelemetryEvent(evt.Reply, tag, client, senderID, evt.RequestData)

	case codec.ReqTypeGetAccessList:
		s.log.Debug("get_access_list", "peer", senderID.String())
		s.handleGetAccessListEvent(evt.Reply, tag, client, senderID, evt.RequestData)

	default:
		s.log.Debug("unhandled request type",
			"type", codec.RequestTypeName(evt.RequestType),
			"peer", senderID.String())
	}
}

// handleGetStatusEvent handles GET_STATUS using the event-based sender.
func (s *Server) handleGetStatusEvent(reply event.ReplyContext, tag uint32, senderID core.MeshCoreID) {
	if s.cfg.Stats == nil {
		return
	}

	stats := s.cfg.Stats.GetStats()
	statsBytes := stats.MarshalBinary()

	resp := make([]byte, 4+ServerStatsSize)
	binary.LittleEndian.PutUint32(resp[0:4], tag)
	copy(resp[4:], statsBytes)

	if s.sender != nil {
		s.sender.SendReply(reply, senderID, codec.PayloadTypeResponse, resp)
	}
}

// handleGetTelemetryEvent handles GET_TELEMETRY using the event-based sender.
func (s *Server) handleGetTelemetryEvent(reply event.ReplyContext, tag uint32, client *ClientInfo, senderID core.MeshCoreID, requestData []byte) {
	if s.cfg.Telemetry == nil {
		return
	}

	body := telemetry.Encode(s.cfg.Telemetry, requestData, client.Permissions)
	resp := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(resp[0:4], tag)
	copy(resp[4:], body)

	if s.sender != nil {
		s.sender.SendReply(reply, senderID, codec.PayloadTypeResponse, resp)
	}
}

const (
	// aclEntrySize is the wire size of one ACL entry in GET_ACCESS_LIST responses:
	// pubkey_prefix(6) + permissions(1).
	aclEntrySize = 7

	// aclPrefixSize is the number of public key bytes included per ACL entry.
	aclPrefixSize = 6

	// maxReplySize is the maximum plaintext response size (firmware: sizeof(reply_data)).
	// The firmware uses a 60-byte buffer: tag(4) + up to 56 bytes of data.
	maxReplySize = 60
)

// handleGetAccessListEvent handles GET_ACCESS_LIST using the event-based sender.
func (s *Server) handleGetAccessListEvent(reply event.ReplyContext, tag uint32, client *ClientInfo, senderID core.MeshCoreID, requestData []byte) {
	if !client.IsAdmin() {
		return
	}

	if len(requestData) >= 2 && (requestData[0] != 0 || requestData[1] != 0) {
		return
	}

	resp := make([]byte, 4, maxReplySize)
	binary.LittleEndian.PutUint32(resp[0:4], tag)

	s.cfg.Clients.ForEach(func(c *ClientInfo) bool {
		if !c.IsAdmin() {
			return true
		}
		if len(resp)+aclEntrySize > maxReplySize {
			return false
		}
		entry := make([]byte, aclEntrySize)
		copy(entry[0:aclPrefixSize], c.ID[:aclPrefixSize])
		entry[aclPrefixSize] = c.Permissions
		resp = append(resp, entry...)
		return true
	})

	if s.sender != nil {
		s.sender.SendReply(reply, senderID, codec.PayloadTypeResponse, resp)
	}
}

// HandlePath processes a decrypted PATH event. Updates client routing
// info and handles piggybacked ACKs.
func (s *Server) HandlePath(evt *event.PathReceived) {
	senderID := evt.From

	// Update client's path if they're in the client store
	ct := s.cfg.Contacts.GetByPubKey(senderID)
	if ct != nil {
		client := s.cfg.Clients.GetClient(senderID)
		if client != nil {
			client.OutPathLen = ct.OutPathLen
			if ct.HasDirectPath() && len(ct.OutPath) > 0 {
				client.OutPath = make([]byte, len(ct.OutPath))
				copy(client.OutPath, ct.OutPath)
			} else {
				client.OutPath = nil
			}
		}
	}

	// Handle piggybacked ACK (already handled by BaseNode's PATH unwrapping,
	// but for PATH packets with unknown inner types we handle here)
	if evt.InnerType == codec.PayloadTypeAck && len(evt.InnerData) >= 4 {
		ackPayload, err := codec.ParseAckPayload(evt.InnerData)
		if err == nil && s.cfg.ACKTracker != nil {
			s.cfg.ACKTracker.Resolve(ackPayload.Checksum)
		}
	}
}

// HandleAdvertReceived processes an advert event. Updates client routing
// info if the advertiser is a known client.
func (s *Server) HandleAdvertReceived(evt *event.AdvertReceived) {
	// Contact update is already handled by BaseNode.
	// Room server only needs to sync routing info to client store.
	if evt.Contact == nil {
		return
	}

	client := s.cfg.Clients.GetClient(evt.Contact.ID)
	if client != nil {
		client.OutPathLen = evt.Contact.OutPathLen
		if evt.Contact.HasDirectPath() && len(evt.Contact.OutPath) > 0 {
			client.OutPath = make([]byte, len(evt.Contact.OutPath))
			copy(client.OutPath, evt.Contact.OutPath)
		} else {
			client.OutPath = nil
		}
	}
}
