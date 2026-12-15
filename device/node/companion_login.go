package node

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/ack"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
)

// maxLoginPasswordLen is the firmware's password length cap.
const maxLoginPasswordLen = 15

// SendLogin sends an ANON_REQ login to a repeater or room server. The plaintext
// format matches firmware: a room server's login carries the contact's
// sync_since after the timestamp; other server types do not. On a login-OK
// response a LoginResponse event fires and the server is tracked for keep-alive.
// Returns the login send time (also used as an internal correlation key).
func (n *CompanionNode) SendLogin(to core.MeshCoreID, password string) (uint32, error) {
	res, err := n.SendLoginResult(to, password)
	return res.Tag, err
}

// SendLoginResult is SendLogin reporting the route and reply timeout too. Its
// Tag is the login send time.
func (n *CompanionNode) SendLoginResult(to core.MeshCoreID, password string) (RequestResult, error) {
	ct := n.base.Contacts().GetByPubKey(to)
	if ct == nil {
		return RequestResult{}, fmt.Errorf("unknown contact %s", to)
	}
	secret, err := n.base.Contacts().GetSharedSecret(to)
	if err != nil {
		return RequestResult{}, fmt.Errorf("shared secret: %w", err)
	}

	now := n.clk.GetCurrentTimeUnique()
	if len(password) > maxLoginPasswordLen {
		password = password[:maxLoginPasswordLen]
	}

	var plaintext []byte
	if ct.Type == codec.NodeTypeRoom {
		plaintext = make([]byte, 8+len(password))
		binary.LittleEndian.PutUint32(plaintext[0:4], now)
		binary.LittleEndian.PutUint32(plaintext[4:8], ct.SyncSince)
		copy(plaintext[8:], password)
	} else {
		plaintext = make([]byte, 4+len(password))
		binary.LittleEndian.PutUint32(plaintext[0:4], now)
		copy(plaintext[4:], password)
	}

	encrypted, err := crypto.EncryptAddressedWithSecret(plaintext, secret)
	if err != nil {
		return RequestResult{}, fmt.Errorf("encrypt login: %w", err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	selfPub := n.base.PublicKey()
	payload := codec.BuildAnonReqPayload(to.Hash(), selfPub, mac, ciphertext)
	pkt := codec.NewPacket(codec.PayloadTypeAnonReq, codec.RouteTypeFlood, payload)
	res := RequestResult{Tag: now}
	res.Flood, res.EstTimeout = n.sendToContact(pkt, ct)

	n.pendingMu.Lock()
	n.pendingLogins[to] = now
	n.pendingMu.Unlock()

	return res, nil
}

// SendKeepAlive sends a keep-alive request to a logged-in server and tracks the
// expected ACK so a reply refreshes the connection's liveness.
func (n *CompanionNode) SendKeepAlive(to core.MeshCoreID) error {
	secret, err := n.base.Contacts().GetSharedSecret(to)
	if err != nil {
		return fmt.Errorf("shared secret: %w", err)
	}

	// Content is timestamp(4) + type(1) + forceSince(4). The server hashes these
	// 9 bytes with the client's pubkey to form the ACK; we send and hash the same.
	var forceSince [4]byte
	content := codec.BuildRequestContent(n.clk.GetCurrentTime(), codec.ReqTypeKeepalive, forceSince[:])

	selfID := n.base.ID()
	if n.ackTracker != nil {
		expected := crypto.ComputeAckHash(content, selfID[:])
		peer := to
		n.ackTracker.Track(expected, ack.PendingACK{
			OnACK: func() { n.connections.Touch(peer) },
		})
	}

	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		return fmt.Errorf("encrypt keepalive: %w", err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(to.Hash(), selfID.Hash(), mac, ciphertext)
	pkt := codec.NewPacket(codec.PayloadTypeReq, codec.RouteTypeFlood, payload)
	n.sendToContact(pkt, n.base.Contacts().GetByPubKey(to))
	return nil
}

// IsConnected reports whether the given server is currently tracked as a live
// keep-alive connection.
func (n *CompanionNode) IsConnected(id core.MeshCoreID) bool {
	return n.connections.IsConnected(id)
}

// Logout stops keeping the connection to the given server alive (firmware
// stopConnection). It does not notify the server.
func (n *CompanionNode) Logout(id core.MeshCoreID) {
	n.connections.Remove(id)
}

// sendToContact routes a packet directly when a path to the contact is known,
// otherwise floods it, and reports the route and reply timeout as firmware's
// sendLogin and sendRequest do.
func (n *CompanionNode) sendToContact(pkt *codec.Packet, ct *contact.ContactInfo) (flood bool, estTimeout time.Duration) {
	airtimeMS := n.airtimeMS(pkt)
	if ct != nil && ct.HasDirectPath() {
		n.base.Router.SendDirectPath(pkt, ct.OutPathLen, ct.OutPath, 0)
		return false, directTimeout(airtimeMS, ct.OutPathLen)
	}
	n.base.Router.SendFloodScoped(pkt)
	return true, floodTimeout(airtimeMS)
}

// onInternalEvent watches responses for login correlation and liveness.
func (n *CompanionNode) onInternalEvent(evt any) {
	switch e := evt.(type) {
	case *event.ResponseReceived:
		n.connections.Touch(e.From) // any response means the server is alive
		handled := n.handleLoginResponse(e) ||
			n.handleStatusResponse(e) ||
			n.handleTelemetryResponse(e) ||
			n.handleBinaryResponse(e)
		if !handled {
			n.base.emitEvent(&event.UnhandledResponse{
				Event:   n.base.baseEvent(e.RawPacket, e.Source, e.From),
				Tag:     e.Tag,
				Content: e.Content,
			})
		}
	case *event.RequestReceived:
		n.answerTelemetryRequest(e)
	case *event.TextMessageReceived:
		n.recordMessageHeard(e)
	}
}

// recordMessageHeard updates the sender as firmware's onPeerDataRecv does:
// plain and signed text set lastmod, and signed text (room posts) raises
// sync_since, so the next room login asks only for newer posts.
func (n *CompanionNode) recordMessageHeard(e *event.TextMessageReceived) {
	if e.TxtType != codec.TxtTypePlain && e.TxtType != codec.TxtTypeSigned {
		return
	}
	store := n.base.Contacts()
	ct := store.GetByPubKey(e.From)
	if ct == nil {
		return
	}
	ct.LastMod = n.base.Clock().GetCurrentTime()
	if e.TxtType == codec.TxtTypeSigned && e.Timestamp > ct.SyncSince {
		ct.SyncSince = e.Timestamp
	}
	_ = store.UpdateContact(ct)
}

// handleLoginResponse promotes a RESP_SERVER_LOGIN_OK from a server we have a
// pending login with into a LoginResponse event and a tracked connection. Like
// firmware, any response from that server is taken as the login reply and
// clears the pending login, so a rejection is consumed too. Reports whether the
// response was consumed.
func (n *CompanionNode) handleLoginResponse(e *event.ResponseReceived) bool {
	n.pendingMu.Lock()
	_, pending := n.pendingLogins[e.From]
	delete(n.pendingLogins, e.From)
	n.pendingMu.Unlock()
	if !pending {
		return false
	}
	// Legacy repeaters answer a good login with a plain "OK" and nothing else.
	if bytes.HasPrefix(e.Content, []byte("OK")) {
		n.base.emitEvent(&event.LoginResponse{
			Event:           event.Event{From: e.From, Timestamp: time.Now()},
			ServerTimestamp: e.Tag,
			Legacy:          true,
		})
		n.log.Info("logged in to legacy server", "peer", e.From.String())
		return true
	}
	// Login-OK content: resp_type(1) + keepalive(1) + admin(1) + perms(1) +
	// random(4) + fw_ver_level(1). See buildRepeaterLoginResponse.
	if len(e.Content) < 4 || e.Content[0] != codec.RespServerLoginOK {
		n.base.emitEvent(&event.LoginFailed{Event: event.Event{From: e.From, Timestamp: time.Now()}})
		n.log.Info("login rejected", "peer", e.From.String())
		return true
	}
	isAdmin := e.Content[2] != 0
	perms := e.Content[3]
	var fwVerLevel uint8
	if len(e.Content) >= 9 {
		fwVerLevel = e.Content[8]
	}

	// Like firmware, only a server that asks for keep-alives gets a connection.
	// None are sent: firmware v1.19's checkConnections is commented out.
	if e.Content[1] != 0 {
		n.connections.Register(e.From)
	}
	n.base.emitEvent(&event.LoginResponse{
		Event:            event.Event{From: e.From, Timestamp: time.Now()},
		Permissions:      perms,
		IsAdmin:          isAdmin,
		AdminByte:        e.Content[2],
		ServerTimestamp:  e.Tag,
		FirmwareVerLevel: fwVerLevel,
	})
	n.log.Info("logged in to server", "peer", e.From.String(), "perms", perms)
	return true
}
