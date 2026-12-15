package node

import (
	"encoding/binary"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
)

// RepeaterFirmwareVersion is the protocol version reported in login responses,
// firmware's FIRMWARE_VER_LEVEL. Level 2 tells apps GET_OWNER_INFO is available.
const RepeaterFirmwareVersion = 0x02

// dispatchEvents routes BaseNode events to the repeater's admin handlers.
func (n *RepeaterNode) dispatchEvents(evt any) {
	switch e := evt.(type) {
	case *event.AnonRequestReceived:
		n.handleAnonRequest(e)
	case *event.RequestReceived:
		n.handleRequest(e)
	case *event.TextMessageReceived:
		n.handleCLIMessage(e)
	case *event.AdvertReceived:
		n.recordNeighbor(e)
	case *event.ContactPathUpdated:
		acl.RecordPath(n.acl, e.Contact.ID, e.Contact.OutPathLen, e.Contact.OutPath, n.base.Clock().GetCurrentTime())
	case *event.PacketReceived:
		// CONTROL packets (node discovery) arrive via the catch-all event.
		if e.RawPacket != nil && e.RawPacket.PayloadType() == codec.PayloadTypeControl {
			n.handleControl(e.RawPacket)
		}
	}
}

// handleLogin authenticates an ANON_REQ login and, on success, records the client
// in the ACL and sends a login response. Typed anon requests (regions/owner/clock)
// are dispatched separately by handleAnonRequest.
func (n *RepeaterNode) handleLogin(evt *event.AnonRequestReceived) {
	// Decrypted login data is timestamp(4) + password(null-terminated).
	if len(evt.Plaintext) < 5 {
		return
	}

	senderTimestamp := binary.LittleEndian.Uint32(evt.Plaintext[0:4])
	password := codec.CString(evt.Plaintext[4:])
	senderID := evt.From

	existing := n.acl.GetClient(senderID)
	existingPerms := acl.Reject
	if existing != nil {
		existingPerms = int(existing.Permissions)
	}

	perm := n.auth.Resolve(existingPerms, password)
	if perm == acl.Reject {
		n.log.Debug("repeater login rejected", "peer", senderID.String())
		return
	}

	// Replay: a login must be newer than the last one seen from this client.
	if existing != nil && senderTimestamp <= existing.LastTimestamp {
		n.log.Debug("repeater login replay", "peer", senderID.String())
		return
	}

	// Guest and read-only passwords are shared, so they never change the role of
	// a saved entry. A blank-password re-login keeps whatever the client had.
	shared := uint8(perm) != codec.PermACLAdmin
	var lastReq uint32
	if existing != nil {
		lastReq = existing.LastReqTimestamp // a new login must not reopen old requests
		if password == "" {
			shared = existing.Shared
		} else if shared && existing.Permissions != 0 && !existing.Shared {
			perm, shared = int(existing.Permissions), false
		}
	}

	// A flood-routed login means any stored direct path may be stale; reset it so
	// the path is rediscovered (firmware sets out_path_len to UNKNOWN here).
	outPathLen, outPath := acl.PathUnknown, []byte(nil)
	if existing != nil && !evt.Reply.HasFloodPath() {
		outPathLen, outPath = existing.OutPathLen, existing.OutPath
	}

	nowTS := n.base.Clock().GetCurrentTime()
	if _, err := n.acl.AddClient(&acl.Client{
		ID:               senderID,
		Permissions:      uint8(perm),
		OutPathLen:       outPathLen,
		OutPath:          outPath,
		LastTimestamp:    senderTimestamp,
		LastReqTimestamp: lastReq,
		LastActivity:     nowTS,
		Shared:           shared,
	}); err != nil {
		n.log.Warn("repeater ACL full, login dropped", "peer", senderID.String(), "error", err)
		return
	}

	// The login may have evicted another client, so resync rather than just add.
	n.syncPeers()

	if evt.Reply.HasFloodPath() {
		if ct := n.base.Contacts().GetByPubKey(senderID); ct != nil {
			ct.OutPathLen = contact.PathUnknown
		}
	}

	n.log.Info("repeater client logged in", "peer", senderID.String(), "perms", perm)

	resp := buildRepeaterLoginResponse(nowTS, uint8(perm))
	if err := n.base.SendReply(evt.Reply, senderID, codec.PayloadTypeResponse, resp); err != nil {
		n.log.Warn("failed to send login response", "error", err)
	}
}

// syncPeers makes the peer table hold exactly the ACL's clients.
func (n *RepeaterNode) syncPeers() {
	if err := acl.SyncPeers(n.acl, n.base.Contacts(), n.base.Clock().GetCurrentTime()); err != nil {
		n.log.Warn("failed to add ACL clients as peers", "error", err)
	}
}

// buildRepeaterLoginResponse builds the login-OK response. Firmware's repeater
// sets byte 6 to 1 for admins and 0 otherwise.
func buildRepeaterLoginResponse(nowTS uint32, perms uint8) []byte {
	var kind uint8
	if perms&codec.PermACLRoleMask == codec.PermACLAdmin {
		kind = 1
	}
	return acl.LoginOK(nowTS, kind, perms, RepeaterFirmwareVersion)
}
