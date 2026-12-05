package event

import "github.com/kabili207/meshcore-go/device/contact"

// PathReceived fires when a PATH packet is decrypted and its routing
// information has been applied to the contact store.
//
// If the PATH bundles a known inner payload type (e.g., ACK or RESPONSE),
// the node emits the appropriate inner event (AckReceived, ResponseReceived)
// instead of PathReceived. This event only fires for PATH packets with
// unknown or unhandled inner types.
type PathReceived struct {
	Event
	Reply ReplyContext

	// ReturnPath is the path data from the PATH content, representing
	// the route back to the sender.
	ReturnPath []byte

	// InnerType is the payload type of the bundled content (e.g.,
	// codec.PayloadTypeAck, codec.PayloadTypeResponse).
	InnerType uint8

	// InnerData is the raw bundled content. For known types this has
	// already been processed and the corresponding event emitted instead.
	InnerData []byte
}

// PathDiscoveryResponse fires when a contact answers CompanionNode's
// SendPathDiscoveryReq. OutPath is the route to the contact, and InPath the
// route the answer took to reach us. Path lengths are wire path_len bytes.
type PathDiscoveryResponse struct {
	Event

	// Tag matches the tag SendPathDiscoveryReq returned.
	Tag uint32

	OutPathLen uint8
	OutPath    []byte
	InPathLen  uint8
	InPath     []byte
}

// TraceReceived fires when a TRACE packet completes its route and returns to
// this node (the trace initiator). It carries the per-hop signal quality
// collected along the traced path.
type TraceReceived struct {
	Event

	// Tag is the trace's unique identifier, matching the SendTrace tag.
	Tag uint32

	// AuthCode is the trace's authentication code, echoed from the request.
	AuthCode uint32

	// Flags is the trace flags byte (lower 2 bits encode the relay hash size).
	Flags uint8

	// SNRs are the per-hop signal-to-noise values (raw, multiply by 0.25 for
	// dB), in route order.
	SNRs []int8

	// PathHashes are the relay hashes of the traced route.
	PathHashes []byte
}

// ContactPathUpdated fires when a PATH packet gives a contact a new direct
// route, before any ACK or response it carries is handled. Firmware's
// onContactPathUpdated, which a companion pushes to the app as PATH_UPDATED.
type ContactPathUpdated struct {
	Event

	// Contact is the stored contact, with its new OutPath.
	Contact *contact.ContactInfo
}
