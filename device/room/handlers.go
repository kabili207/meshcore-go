package room

import (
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

// syncPeers makes the contact store hold exactly the room's clients.
func (s *Server) syncPeers() {
	if s.cfg.Contacts == nil || s.cfg.Clients == nil || s.cfg.Clock == nil {
		return
	}
	if err := acl.SyncPeers(s.cfg.Clients, s.cfg.Contacts, s.cfg.Clock.GetCurrentTime()); err != nil {
		s.log.Warn("failed to add clients as peers", "error", err)
	}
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
	password := codec.CString(evt.Plaintext[8:])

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
			Client: acl.Client{ID: senderID, OutPathLen: acl.PathUnknown},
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
	s.clearPendingAck(client)
	client.LastActivity = nowTS
	client.Permissions = uint8(perm)
	// A flood-routed login means any stored direct path may be stale (the client
	// moved or lost the route). Reset it so the path is rediscovered, matching
	// firmware, which sets out_path_len to UNKNOWN on a flood login.
	if evt.Reply.HasFloodPath() {
		client.OutPathLen, client.OutPath = acl.PathUnknown, nil
	}
	// Stores persist on Add/Update, and the Add above saw none of these fields.
	if err := s.cfg.Clients.UpdateClient(client); err != nil {
		s.log.Warn("failed to update client", "error", err)
	}

	// The login may have evicted another client, so resync rather than just add.
	s.syncPeers()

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
	s.holdPush() // let the response arrive before any post
}

// sendLoginResponseEvent sends a login OK response using the event-based sender.
func (s *Server) sendLoginResponseEvent(reply event.ReplyContext, recipientID core.MeshCoreID, perms uint8, nowTS uint32) {
	// Firmware's room server sets byte 6 to 1 for admins, 2 for a client with
	// no permissions, and 0 otherwise.
	var kind uint8
	switch {
	case perms&codec.PermACLRoleMask == codec.PermACLAdmin:
		kind = 1
	case perms == 0:
		kind = 2
	}
	resp := acl.LoginOK(nowTS, kind, perms, FirmwareVersion)

	if s.sender != nil {
		if err := s.sender.SendReply(reply, recipientID, codec.PayloadTypeResponse, resp); err != nil {
			s.log.Warn("failed to send login response", "error", err)
		}
	}
	s.log.Debug("sent login response", "peer", recipientID.String())
}

// HandleTextMessage processes a decrypted text message event from a client, as
// firmware's room server does in onPeerDataRecv: plain text from a non-guest is
// posted and ACKed, CLI from an admin is answered, and anything else is ignored.
// A retry (the same timestamp again) is ACKed but not posted or run again.
func (s *Server) HandleTextMessage(evt *event.TextMessageReceived) {
	senderID := evt.From

	client := s.cfg.Clients.GetClient(senderID)
	if client == nil {
		s.log.Debug("addressed from non-client", "peer", senderID.String())
		return
	}
	switch evt.TxtType {
	case codec.TxtTypePlain, codec.TxtTypeCLI, codec.TxtTypeCLICommand:
	default:
		return
	}

	content := codec.BuildTxtMsgContent(evt.Timestamp, evt.TxtType, evt.Attempt, evt.Message, nil)
	if s.echo.Matches(content) {
		s.log.Debug("text is our own CLI reply, dropping", "peer", senderID.String())
		return
	}
	if evt.Timestamp < client.LastTimestamp {
		s.log.Debug("txt replay", "peer", senderID.String(), "ts", evt.Timestamp)
		return
	}
	isRetry := evt.Timestamp == client.LastTimestamp
	client.LastTimestamp = evt.Timestamp
	client.LastActivity = s.cfg.Clock.GetCurrentTime()
	client.PushFailures = 0

	if evt.TxtType != codec.TxtTypePlain {
		if client.IsAdmin() && !isRetry {
			s.handleCLICommandEvent(evt.Reply, senderID, evt.Message, evt.Timestamp)
		}
		return
	}
	if client.IsGuest() {
		return
	}
	if !isRetry {
		s.storePost(senderID, evt.Message)
	}
	if s.sender != nil {
		s.sender.SendTextACK(evt.Reply, senderID, crypto.ComputeAckHash(content, senderID[:]))
	}
}

// maxPostTextLen is the longest post firmware keeps (MAX_POST_TEXT_LEN - 1).
const maxPostTextLen = 150

// storePost adds a post, stamped with our own clock. A room.post command
// stores one under the room's own key.
func (s *Server) storePost(senderID core.MeshCoreID, message string) {
	message = codec.TruncateUTF8(message, maxPostTextLen)
	postNowTS := s.cfg.Clock.GetCurrentTimeUnique()
	_ = s.cfg.Posts.AddPost(&PostInfo{
		Timestamp: postNowTS,
		SenderID:  senderID,
		Content:   codec.BuildTxtMsgContent(postNowTS, codec.TxtTypePlain, 0, message, nil),
	})
	if s.cfg.PostCounter != nil {
		s.cfg.PostCounter.IncrementPosted()
	}
	s.holdPush()
	s.log.Debug("post stored", "sender", senderID.String(), "timestamp", postNowTS)
}

// handleCLICommandEvent processes a CLI command and sends the reply via the event-based sender.
func (s *Server) handleCLICommandEvent(reply event.ReplyContext, senderID core.MeshCoreID, cmd string, cmdTS uint32) {
	s.log.Debug("cli command",
		"peer", senderID.String(),
		"cmd", cmd)

	replyText, captured := s.captureCLI(cmdTS, cmd)
	prefix := ""
	if !captured {
		prefix, cmd = cli.SplitReplyPrefix(cmd)
		replyText = s.executeCLI(cmdTS, cmd)
	}
	if replyText == "" {
		return
	}

	nowTS := cli.ReplyTimestamp(s.cfg.Clock.GetCurrentTimeUnique(), cmdTS)
	content := codec.BuildTxtMsgContent(nowTS, codec.TxtTypeCLI, 0, prefix+replyText, nil)
	s.echo.Note(content)
	// Firmware's room server answers CLI with the plain response delay; only the
	// repeater uses the longer cli.ReplyDelay. The reply is a text message, never
	// a PATH return.
	reply.Delay = router.ServerResponseDelay
	reply.FloodPath = nil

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
	client.PushFailures = 0 // so pushes resume if they had failed

	tag := evt.Tag

	switch evt.RequestType {
	case codec.ReqTypeKeepalive:
		s.log.Debug("keepalive", "peer", senderID.String())

		// Firmware handles only a direct keep-alive, and answers it only along
		// the client's known out_path.
		if evt.RawPacket != nil && !evt.RawPacket.IsDirect() {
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
		s.clearPendingAck(client)
		if !evt.Reply.HasDirectPath() {
			s.log.Debug("keepalive without direct path, not responding", "peer", senderID.String())
			return
		}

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
	body := telemetry.Encode(s.cfg.Telemetry, requestData, client.Permissions)
	resp := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(resp[0:4], tag)
	copy(resp[4:], body)

	if s.sender != nil {
		s.sender.SendReply(reply, senderID, codec.PayloadTypeResponse, resp)
	}
}

// handleGetAccessListEvent handles GET_ACCESS_LIST using the event-based sender.
func (s *Server) handleGetAccessListEvent(reply event.ReplyContext, tag uint32, client *ClientInfo, senderID core.MeshCoreID, requestData []byte) {
	if !client.IsAdmin() {
		return
	}

	resp, ok := acl.AccessList(s.cfg.Clients, tag, requestData, (*acl.Client).IsAdmin)
	if !ok {
		return
	}

	if s.sender != nil {
		s.sender.SendReply(reply, senderID, codec.PayloadTypeResponse, resp)
	}
}

// HandlePath processes a decrypted PATH event carrying a piggybacked ACK.
func (s *Server) HandlePath(evt *event.PathReceived) {
	// Handle piggybacked ACK (already handled by BaseNode's PATH unwrapping,
	// but for PATH packets with unknown inner types we handle here)
	if evt.InnerType == codec.PayloadTypeAck && len(evt.InnerData) >= 4 {
		ackPayload, err := codec.ParseAckPayload(evt.InnerData)
		if err == nil && s.cfg.ACKTracker != nil {
			s.cfg.ACKTracker.Resolve(ackPayload.Checksum)
		}
	}
}

// HandleContactPathUpdated stores the route a PATH packet gave a client in its
// entry, so it survives a restart.
func (s *Server) HandleContactPathUpdated(evt *event.ContactPathUpdated) {
	if s.cfg.Clients == nil || s.cfg.Clock == nil || evt.Contact == nil {
		return
	}
	acl.RecordPath(s.cfg.Clients, evt.Contact.ID, evt.Contact.OutPathLen, evt.Contact.OutPath, s.cfg.Clock.GetCurrentTime())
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
