package node

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/transport"
)

// telemPermBase is the firmware TELEM_PERM_BASE permission bit.
const telemPermBase = 0x01

// ResetPath forgets the known direct path to a contact, forcing the next send to
// flood and rediscover the route (firmware resetPathTo / CMD_RESET_PATH).
func (n *CompanionNode) ResetPath(to core.MeshCoreID) {
	if ct := n.base.Contacts().GetByPubKey(to); ct != nil {
		ct.OutPathLen = contact.PathUnknown
		_ = n.base.Contacts().UpdateContact(ct)
	}
}

// SendPathDiscovery re-establishes the direct path to a contact by sending a
// base-telemetry request over flood: the flooded request draws a PATH return
// that updates the contact's out_path. Firmware models this as a forced-flood
// telemetry request (CMD_SEND_PATH_DISCOVERY_REQ).
func (n *CompanionNode) SendPathDiscovery(to core.MeshCoreID) error {
	_, _, err := n.SendPathDiscoveryReq(to)
	return err
}

// SendPathDiscoveryReq is SendPathDiscovery that also returns the request tag
// and how long to wait for the answer. The answer arrives as an
// event.PathDiscoveryResponse with the same tag.
func (n *CompanionNode) SendPathDiscoveryReq(to core.MeshCoreID) (tag uint32, estTimeout time.Duration, err error) {
	secret, err := n.base.Contacts().GetSharedSecret(to)
	if err != nil {
		return 0, 0, fmt.Errorf("shared secret: %w", err)
	}

	tag = n.clk.GetCurrentTimeUnique()
	// Request data: inverse permission mask (base only) + 3 reserved bytes + a
	// random blob to keep the packet hash unique across retries.
	reqData := make([]byte, 8)
	reqData[0] = ^uint8(telemPermBase)
	_, _ = rand.Read(reqData[4:8])
	content := codec.BuildRequestContent(tag, codec.ReqTypeGetTelemetry, reqData)
	n.pendingDiscovery.Store(tag)

	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		return 0, 0, fmt.Errorf("encrypt path discovery: %w", err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	selfID := n.base.ID()
	payload := codec.BuildAddressedPayload(to.Hash(), selfID.Hash(), mac, ciphertext)
	pkt := codec.NewPacket(codec.PayloadTypeReq, codec.RouteTypeFlood, payload)
	// Always flood, even if a (possibly stale) direct path is known.
	n.base.Router.SendFloodScoped(pkt)
	return tag, floodTimeout(n.airtimeMS(pkt)), nil
}

// shouldReciprocatePath reports whether a flooded PATH should get a reciprocal
// PATH. The answer to our own path discovery does not, and is reported as an
// event.PathDiscoveryResponse instead of a response (firmware
// MyMesh::onContactPathRecv).
func (n *CompanionNode) shouldReciprocatePath(pkt *codec.Packet, src transport.PacketSource, from *contact.ContactInfo, content *codec.PathContent) (reciprocate, consumed bool) {
	if content.ExtraType == codec.PayloadTypeResponse && len(content.Extra) > 4 {
		resp, err := codec.ParseResponseContent(content.Extra)
		if err == nil && resp.Tag != 0 && n.pendingDiscovery.CompareAndSwap(resp.Tag, 0) {
			n.base.emitEvent(&event.PathDiscoveryResponse{
				Event:      n.base.baseEvent(pkt, src, from.ID),
				Tag:        resp.Tag,
				OutPathLen: content.PathLen,
				OutPath:    content.Path,
				InPathLen:  pkt.PathLen,
				InPath:     pkt.Path,
			})
			return false, true
		}
	}
	return true, false
}

// SendTrace broadcasts a TRACE along the given relay-hash route, collecting the
// per-hop SNR. When the trace returns it is delivered as a TraceReceived event
// matched by tag. The caller supplies tag (a correlation id it chooses) and
// authCode. flags encodes the relay hash size in its lower two bits; path is the
// concatenated relay hashes of the round trip.
func (n *CompanionNode) SendTrace(tag, authCode uint32, flags uint8, path []byte) error {
	_, err := n.SendTraceResult(tag, authCode, flags, path)
	return err
}

// SendTraceResult is SendTrace reporting the reply timeout too. A trace is
// always direct, and firmware counts one hop per relay hash in path.
func (n *CompanionNode) SendTraceResult(tag, authCode uint32, flags uint8, path []byte) (RequestResult, error) {
	payload := codec.BuildTracePayload(tag, authCode, flags, path)
	pkt := codec.NewPacket(codec.PayloadTypeTrace, codec.RouteTypeDirect, payload)
	hops := uint8(len(path) >> (flags & 0x03))
	res := RequestResult{Tag: tag, EstTimeout: directTimeout(n.airtimeMS(pkt), hops)}
	n.base.Router.SendTrace(pkt)
	return res, nil
}
