package event

// AnonRequestReceived fires after an anonymous request (ANON_REQ) packet is
// successfully decrypted. Anonymous requests use an ephemeral keypair and do
// not require a pre-existing contact relationship. This is primarily used for
// login/authentication flows (e.g., room server login).
type AnonRequestReceived struct {
	Event
	Reply ReplyContext

	// EphemeralPubKey is the sender's ephemeral Ed25519 public key used for
	// this single request. The ReplyContext.SharedSecret is derived from this
	// key and the node's private key.
	EphemeralPubKey [32]byte

	// Plaintext is the raw decrypted payload. The format depends on the
	// application protocol — for room server login this contains:
	// timestamp(4) + syncSince(4) + password(null-terminated).
	// Consumers parse this according to their protocol.
	Plaintext []byte
}

// RequestReceived fires after an addressed REQ packet is successfully decrypted
// and parsed. REQ packets are used for structured queries such as stats, telemetry,
// access lists, and keepalive signals.
type RequestReceived struct {
	Event
	Reply ReplyContext

	// RequestType identifies the type of request. See codec.ReqType* constants:
	// ReqTypeLogin, ReqTypeGetStats, ReqTypeKeepalive, ReqTypeGetTelemetry,
	// ReqTypeGetMinMaxAvg, ReqTypeGetAccessList, ReqTypeGetNeighbors, ReqTypeGetOwnerInfo,
	// ReqTypeSubscribe, ReqTypeUnsubscribe.
	RequestType uint8

	// RequestData is the request-specific data following the type byte.
	// Format depends on RequestType. May be empty.
	RequestData []byte

	// Tag is the request's timestamp field, reflected in responses so the
	// sender can match responses to requests.
	Tag uint32

	// RegionID is the router region map ID of the region the request was
	// flooded in (see router.Router.RequestRegion), or 0 when there is none.
	RegionID uint16
}

// ResponseReceived fires after an addressed RESPONSE packet is successfully
// decrypted. Responses are replies to REQ or ANON_REQ packets.
type ResponseReceived struct {
	Event
	Reply ReplyContext

	// Tag is the response tag, matching the Tag from the original request.
	Tag uint32

	// Content is the response payload following the tag. Format depends
	// on the original request type.
	Content []byte
}

// LoginResponse fires when a server accepts a login (RESP_SERVER_LOGIN_OK)
// following a SendLogin. The embedded Event's From field is the server that
// accepted the login.
type LoginResponse struct {
	Event

	// Permissions is the ACL permission byte the server granted (see
	// codec.PermACL* constants).
	Permissions uint8

	// IsAdmin is true if the server granted admin access.
	IsAdmin bool

	// AdminByte is the response's raw is_admin byte. A room server sends 2
	// for a guest with no permissions.
	AdminByte uint8

	// Legacy is true when an old repeater answered with a plain "OK".
	Legacy bool

	// ServerTimestamp is the server's clock at login (the response tag).
	ServerTimestamp uint32

	// FirmwareVerLevel is the server's firmware version level, used by clients
	// to gate which admin features they offer.
	FirmwareVerLevel uint8
}

// LoginFailed fires when a server with a pending login answers with anything
// other than a successful login. The embedded Event's From field is the
// server.
type LoginFailed struct {
	Event
}

// TelemetryResponse fires when a peer answers a SendTelemetryReq. The embedded
// Event's From field is the responding peer.
type TelemetryResponse struct {
	Event

	// Data is the CayenneLPP-encoded telemetry payload. Decoding is the
	// application's responsibility.
	Data []byte
}

// BinaryResponse fires when a peer answers a SendBinaryReq. The embedded
// Event's From field is the responding peer.
type BinaryResponse struct {
	Event

	// Tag is the request tag SendBinaryReq returned.
	Tag uint32

	// Data is the response body after the tag, possibly followed by AES
	// padding.
	Data []byte
}

// UnhandledResponse fires on a companion node for a RESPONSE that matches no
// pending login, status, telemetry or binary request. Sensor push telemetry
// arrives this way. Firmware v1.18 forwards these to the app as
// PUSH_CODE_BINARY_RESPONSE.
type UnhandledResponse struct {
	Event

	// Tag is the response's leading 4 bytes. For sensor pushes it is the
	// subscription's push_tag.
	Tag uint32

	// Content is the response body after the tag.
	Content []byte
}

// StatusResponse fires when a device-status reply (from SendStatusReq) is
// received from a repeater or room server.
type StatusResponse struct {
	Event

	// Data is the serialized RepeaterStats blob from the peer, forwarded as
	// received. Parsing is the application's responsibility.
	Data []byte
}
