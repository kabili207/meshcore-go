// Package node provides high-level node abstractions for MeshCore networks.
//
// The BaseNode is the shared foundation for all node types. It owns the
// identity, router, transports, contact store, and event dispatch pipeline.
// Raw packets from the router are converted into typed events (defined in
// the event package) before being delivered to consumers.
//
// Node types (CompanionNode, RoomNode, RepeaterNode) compose BaseNode and
// add type-specific behavior.
package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/ack"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/transport"
)

// TransportOption pairs a transport with its packet source identifier.
type TransportOption struct {
	Transport transport.Transport
	Source    transport.PacketSource
	Name      string // Human-readable name for events (e.g., "mqtt", "serial")
}

const (
	// pathExtraNone is firmware's dummy extra type for a PATH with no payload.
	pathExtraNone = 0xFF

	// reciprocalPathDelay matches the delay firmware gives a reciprocal PATH.
	reciprocalPathDelay = 500 * time.Millisecond

	// returnPathRetryDelay matches firmware's handleReturnPathRetry.
	returnPathRetryDelay = 3 * time.Second
)

// BaseConfig contains configuration shared by all node types.
type BaseConfig struct {
	// PrivateKey is the node's Ed25519 private key (64 bytes: seed + pubkey).
	PrivateKey ed25519.PrivateKey

	// Contacts is the contact store for peer management.
	Contacts contact.ContactStore

	// Clock provides timestamps. If nil, a default clock is created.
	Clock *clock.Clock

	// ACKTracker tracks pending ACKs. If nil, ACK resolution events still
	// fire but no tracking/retry is performed.
	ACKTracker *ack.Tracker

	// Router is an existing router to use. If nil, a new router is created
	// from RouterConfig.
	Router *router.Router

	// RouterConfig is used to create a new router when Router is nil.
	RouterConfig router.Config

	// Transports to register with the router.
	Transports []TransportOption

	// ForwardPackets enables packet forwarding (repeater behavior).
	ForwardPackets bool

	// AutoACK controls whether the node automatically sends ACK packets
	// for received text messages. Default: true.
	AutoACK *bool

	// AutoUpdateContacts controls whether the node automatically updates
	// the contact store from valid ADVERTs. Default: true.
	AutoUpdateContacts *bool

	// ExtraAckTransmits sends this many redundant multipart ACK copies over a
	// known direct path when auto-ACKing a direct message (firmware multi_acks).
	// Default: 0 (off) — appropriate for reliable transports.
	ExtraAckTransmits int

	// EventHandlers are registered during construction (before Run).
	EventHandlers []event.Handler

	// Logger for node events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// BaseNode is the shared foundation for all node types. It handles the
// packet→event pipeline: decrypting, parsing, auto-ACK, contact updates,
// and typed event dispatch.
type BaseNode struct {
	// Identity
	privateKey ed25519.PrivateKey
	publicKey  [32]byte
	id         core.MeshCoreID

	// Core components
	Router   *router.Router
	contacts contact.ContactStore
	clock    *clock.Clock
	ack      *ack.Tracker

	// Configuration
	autoACK            bool
	autoUpdateContacts bool
	autoAdd            atomic.Pointer[AutoAddPolicy] // nil adds every new node

	// reciprocatePath sees each PATH before its route is stored. It decides
	// whether a flooded one gets a reciprocal PATH, and whether the node
	// consumed it. Nil means never reciprocate, as on repeaters and rooms.
	reciprocatePath func(pkt *codec.Packet, src transport.PacketSource, from *contact.ContactInfo, content *codec.PathContent) (reciprocate, consumed bool)

	extraAckTransmits atomic.Int32

	// Transports registered at construction time.
	transports []TransportOption

	// Event system
	eventMu       sync.RWMutex
	eventHandlers []event.Handler

	// Group channels: channel hash -> shared key, for GRP_TXT/GRP_DATA decryption.
	channelMu sync.RWMutex
	// channels maps a 1-byte channel hash to every key registered under it.
	// A hash can collide across channels, so decode tries each key and lets MAC
	// verification pick the right one (matching firmware's searchChannelsByHash).
	channels map[uint8][][]byte

	log *slog.Logger
}

// NewBase creates a BaseNode from the given configuration. It does not start
// any background goroutines — call the owning node type's Run method for that.
func NewBase(cfg BaseConfig) (*BaseNode, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Derive public key and ID from private key
	var pubKey [32]byte
	copy(pubKey[:], cfg.PrivateKey.Public().(ed25519.PublicKey))
	var id core.MeshCoreID
	copy(id[:], pubKey[:])

	clk := cfg.Clock
	if clk == nil {
		clk = clock.New()
	}

	autoACK := true
	if cfg.AutoACK != nil {
		autoACK = *cfg.AutoACK
	}

	autoUpdate := true
	if cfg.AutoUpdateContacts != nil {
		autoUpdate = *cfg.AutoUpdateContacts
	}

	// Create or use provided router
	r := cfg.Router
	if r == nil {
		routerCfg := cfg.RouterConfig
		routerCfg.SelfID = id
		routerCfg.ForwardPackets = cfg.ForwardPackets
		if routerCfg.Logger == nil {
			routerCfg.Logger = logger
		}
		r = router.New(routerCfg)
	}

	b := &BaseNode{
		privateKey:         cfg.PrivateKey,
		publicKey:          pubKey,
		id:                 id,
		Router:             r,
		contacts:           cfg.Contacts,
		clock:              clk,
		ack:                cfg.ACKTracker,
		transports:         cfg.Transports,
		autoACK:            autoACK,
		autoUpdateContacts: autoUpdate,
		log:                logger.WithGroup("node"),
	}
	if cfg.ExtraAckTransmits > 0 {
		b.SetExtraAckTransmits(cfg.ExtraAckTransmits)
	}

	// Register event handlers from config
	for _, h := range cfg.EventHandlers {
		b.eventHandlers = append(b.eventHandlers, h)
	}

	// Register transports
	for _, t := range cfg.Transports {
		r.AddTransport(t.Transport, t.Source)

		// Wire transport state changes to events
		name := t.Name
		t.Transport.SetStateHandler(func(_ transport.Transport, evt transport.Event) {
			b.emitEvent(&event.TransportStateChanged{
				TransportName: name,
				State:         evt,
			})
		})
	}

	// Wire the router's packet handler to our dispatch pipeline
	r.SetPacketHandler(b.processPacket)

	return b, nil
}

// StartTransports starts all registered transports. Returns the first error
// encountered. Transports that started successfully before the error are not
// stopped — the caller should cancel ctx to shut everything down.
func (b *BaseNode) StartTransports(ctx context.Context) error {
	for _, t := range b.transports {
		if err := t.Transport.Start(ctx); err != nil {
			return fmt.Errorf("start transport %q: %w", t.Name, err)
		}
	}
	return nil
}

// ID returns the node's MeshCoreID.
func (b *BaseNode) ID() core.MeshCoreID { return b.id }

// PublicKey returns the node's 32-byte Ed25519 public key.
func (b *BaseNode) PublicKey() [32]byte { return b.publicKey }

// PrivateKey returns the node's Ed25519 private key.
func (b *BaseNode) PrivateKey() ed25519.PrivateKey { return b.privateKey }

// Contacts returns the contact store.
func (b *BaseNode) Contacts() contact.ContactStore { return b.contacts }

// Clock returns the node's clock.
func (b *BaseNode) Clock() *clock.Clock { return b.clock }

// OnEvent registers an event handler. Handlers are called synchronously
// in the order they were registered. Safe to call from multiple goroutines.
func (b *BaseNode) OnEvent(fn event.Handler) {
	b.eventMu.Lock()
	defer b.eventMu.Unlock()
	b.eventHandlers = append(b.eventHandlers, fn)
}

// emitEvent dispatches an event to all registered handlers.
func (b *BaseNode) emitEvent(evt any) {
	b.eventMu.RLock()
	handlers := b.eventHandlers
	b.eventMu.RUnlock()
	for _, fn := range handlers {
		fn(evt)
	}
}

// SendReply sends an encrypted response using a ReplyContext from a received
// event. Automatically chooses the routing strategy:
//   - If the original packet was flood-routed: wraps response in PATH packet
//   - If a direct path is known: sends via direct routing
//   - Otherwise: sends via flood
func (b *BaseNode) SendReply(reply event.ReplyContext, to core.MeshCoreID, payloadType uint8, plaintext []byte) error {
	if reply.Delay == 0 {
		reply.Delay = router.ServerResponseDelay
	}
	if reply.HasFloodPath() {
		return b.sendPathReturn(reply, to, payloadType, plaintext)
	}
	return b.sendEncryptedResponse(reply, to, payloadType, plaintext)
}

// sendEncryptedResponse encrypts and sends a response as an addressed packet.
func (b *BaseNode) sendEncryptedResponse(reply event.ReplyContext, to core.MeshCoreID, payloadType uint8, plaintext []byte) error {
	encrypted, err := crypto.EncryptAddressedWithSecret(plaintext, reply.SharedSecret)
	if err != nil {
		return err
	}

	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(to.Hash(), b.id.Hash(), mac, ciphertext)
	pkt := codec.NewPacket(payloadType, codec.RouteTypeFlood, payload)

	if reply.HasDirectPath() {
		b.Router.SendDirectPath(pkt, reply.DirectPathLen, reply.DirectPath, reply.Delay)
	} else {
		b.Router.SendFloodReply(pkt, reply.ReplyScope, reply.PathHashSize, reply.Delay)
	}
	return nil
}

// sendPathReturn wraps a response in a PATH packet with the reversed flood
// path, matching firmware's createPathReturn() behavior.
func (b *BaseNode) sendPathReturn(reply event.ReplyContext, to core.MeshCoreID, extraType uint8, plaintext []byte) error {
	// Firmware's MAX_COMBINED_PATH check; when it fails, nothing is sent.
	if len(reply.FloodPath)+len(plaintext)+5 > codec.MaxPacketPayload-2-crypto.CipherBlockSize {
		return fmt.Errorf("path return too long: %d path bytes and %d extra", len(reply.FloodPath), len(plaintext))
	}
	hashSize := reply.PathHashSize
	if hashSize == 0 {
		hashSize = 1 // default to 1-byte hashes
	}
	pathContent := codec.BuildPathContent(reply.FloodPath, hashSize, extraType, plaintext)

	pkt, err := b.buildPathPacket(reply.SharedSecret, to, pathContent)
	if err != nil {
		return err
	}

	b.Router.SendFloodReply(pkt, reply.ReplyScope, reply.PathHashSize, reply.Delay)
	return nil
}

// sendReciprocalPath answers a flooded PATH with the route that flood took, so
// the sender can reach us directly too. It goes straight down the route the PATH
// just gave us, as in firmware's Mesh::onRecvPacket.
func (b *BaseNode) sendReciprocalPath(flood *codec.Packet, secret []byte, to core.MeshCoreID, routeLen uint8, route []byte, delay time.Duration) error {
	// With no real payload, a random blob keeps the packet hash unique.
	blob := make([]byte, 4)
	_, _ = rand.Read(blob)
	content := codec.BuildPathContent(flood.Path, flood.PathInfo().HashSize, pathExtraNone, blob)

	pkt, err := b.buildPathPacket(secret, to, content)
	if err != nil {
		return err
	}
	b.Router.SendDirectPath(pkt, routeLen, route, delay)
	return nil
}

// retryReturnPath resends our route when a peer we can reach directly is still
// flooding to us, since it may have missed the reciprocal PATH. Firmware's
// handleReturnPathRetry does this for ACKs and responses on companions.
func (b *BaseNode) retryReturnPath(flood *codec.Packet, ct *contact.ContactInfo) {
	if b.reciprocatePath == nil || !flood.IsFlood() || !ct.HasDirectPath() {
		return
	}
	secret, err := b.contacts.GetSharedSecret(ct.ID)
	if err != nil {
		b.log.Debug("failed to get secret for return path retry", "error", err)
		return
	}
	if err := b.sendReciprocalPath(flood, secret, ct.ID, ct.OutPathLen, ct.OutPath, returnPathRetryDelay); err != nil {
		b.log.Debug("failed to retry return path", "error", err)
	}
}

func (b *BaseNode) buildPathPacket(secret []byte, to core.MeshCoreID, content []byte) (*codec.Packet, error) {
	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		return nil, err
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(to.Hash(), b.id.Hash(), mac, ciphertext)
	return codec.NewPacket(codec.PayloadTypePath, codec.RouteTypeFlood, payload), nil
}

// SendACK sends a 4-byte ACK packet to the recipient as the reply to a request,
// such as a room keep-alive, after router.ServerResponseDelay.
func (b *BaseNode) SendACK(to core.MeshCoreID, ackHash uint32) {
	b.sendAckPayload(to, codec.BuildAckPayload(ackHash), router.ServerResponseDelay)
}

// SendACKPayload sends an ACK with a caller-supplied wire payload. It routes
// direct when a path to the recipient is known, else floods.
func (b *BaseNode) SendACKPayload(to core.MeshCoreID, payload []byte) {
	b.sendAckPayload(to, payload, router.ServerResponseDelay)
}

// GetExtraAckTransmits returns the number of redundant multipart ACK copies
// sent per ACK (firmware's multi_acks setting).
func (b *BaseNode) GetExtraAckTransmits() int {
	return int(b.extraAckTransmits.Load())
}

// SetExtraAckTransmits sets the number of redundant multipart ACK copies sent
// per ACK. Negative values are clamped to 0.
func (b *BaseNode) SetExtraAckTransmits(n int) {
	if n < 0 {
		n = 0
	}
	b.extraAckTransmits.Store(int32(n))
	b.Router.SetExtraAckTransmits(n) // forwarded ACKs use the same setting
}

// SendTextACK ACKs a text message the way firmware's room server does: a
// 4-byte ACK along the sender's stored path, after any multi-ACK copies, or
// flooded in the message's scope with its path hash size when there is none.
func (b *BaseNode) SendTextACK(reply event.ReplyContext, to core.MeshCoreID, ackHash uint32) {
	payload := codec.BuildAckPayload(ackHash)
	if ct := b.contacts.GetByPubKey(to); ct != nil && ct.HasDirectPath() {
		b.sendTextAck(ct, payload)
		return
	}
	pkt := codec.NewPacket(codec.PayloadTypeAck, codec.RouteTypeFlood, payload)
	b.Router.SendFloodReply(pkt, reply.ReplyScope, reply.PathHashSize, router.TxtAckDelay)
}

// sendTextAck ACKs a received text message the way firmware's sendAckTo does,
// after router.TxtAckDelay. With a direct path, the ExtraAckTransmits multipart
// copies (firmware's multi_acks) go first, MultiAckSpacing apart, then the ACK
// itself. The receiver deduplicates, so only one resolves. Without a path the
// ACK is flooded, with no extra copies.
func (b *BaseNode) sendTextAck(ct *contact.ContactInfo, ackPayload []byte) {
	if !ct.HasDirectPath() {
		b.sendAckPayload(ct.ID, ackPayload, router.TxtAckDelay)
		return
	}
	d := router.TxtAckDelay
	extra := int(b.extraAckTransmits.Load())
	for i := 0; i < extra; i++ {
		remaining := uint8(extra - i)
		mp := codec.BuildMultipartPayload(remaining, codec.PayloadTypeAck, ackPayload)
		pkt := codec.NewPacket(codec.PayloadTypeMultipart, codec.RouteTypeDirect, mp)
		b.Router.SendDirectPath(pkt, ct.OutPathLen, ct.OutPath, d)
		d += router.MultiAckSpacing
	}
	b.Router.SendDirectPath(codec.NewPacket(codec.PayloadTypeAck, codec.RouteTypeDirect, ackPayload), ct.OutPathLen, ct.OutPath, d)
}

// sendAckPayload sends an ACK with a caller-supplied wire payload: 4 bytes for
// signed/keepalive ACKs, or the 6-byte extended form for plain text messages
// (see codec.BuildAckPayloadExt).
func (b *BaseNode) sendAckPayload(to core.MeshCoreID, payload []byte, delay time.Duration) {
	pkt := codec.NewPacket(codec.PayloadTypeAck, codec.RouteTypeFlood, payload)

	ct := b.contacts.GetByPubKey(to)
	if ct != nil && ct.HasDirectPath() {
		b.Router.SendDirectPath(pkt, ct.OutPathLen, ct.OutPath, delay)
	} else {
		b.Router.SendFloodScopedDelayed(pkt, delay)
	}
}

// SendToContact sends an encrypted packet to a contact by looking up
// the shared secret and routing info from the contact store. This is used
// for proactive sends (like the room server's sync loop) that aren't in
// response to a received event. Without a direct path it floods with
// Router.SendFloodScoped.
func (b *BaseNode) SendToContact(to core.MeshCoreID, payloadType uint8, plaintext []byte) error {
	return b.sendToContact(to, payloadType, plaintext, nil)
}

// sendToContact is SendToContact, flooding in scope when it is non-nil.
func (b *BaseNode) sendToContact(to core.MeshCoreID, payloadType uint8, plaintext []byte, scope *router.TransportKey) error {
	secret, err := b.contacts.GetSharedSecret(to)
	if err != nil {
		return fmt.Errorf("get shared secret for %s: %w", to, err)
	}

	encrypted, err := crypto.EncryptAddressedWithSecret(plaintext, secret)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(to.Hash(), b.id.Hash(), mac, ciphertext)
	pkt := codec.NewPacket(payloadType, codec.RouteTypeFlood, payload)

	ct := b.contacts.GetByPubKey(to)
	switch {
	case ct != nil && ct.HasDirectPath():
		b.Router.SendDirectPath(pkt, ct.OutPathLen, ct.OutPath, 0)
	case scope != nil:
		b.Router.SendFloodWithKey(pkt, *scope)
	default:
		b.Router.SendFloodScoped(pkt)
	}
	return nil
}

// buildReplyContext constructs a ReplyContext from a decrypted addressed packet.
func (b *BaseNode) buildReplyContext(pkt *codec.Packet, ct *contact.ContactInfo, secret []byte) event.ReplyContext {
	reply := event.ReplyContext{
		SharedSecret:  secret,
		DirectPathLen: ct.OutPathLen,
		// Resolve here, while the request packet is in hand: the transport code
		// is an HMAC over its payload and cannot be matched later.
		ReplyScope: b.Router.ResolveReplyScope(pkt),
		// A flooded reply uses the request's hash size, direct requests included.
		PathHashSize: pkt.PathHashSize,
	}
	if ct.HasDirectPath() {
		reply.DirectPath = make([]byte, len(ct.OutPath))
		copy(reply.DirectPath, ct.OutPath)
	}
	if pkt.IsFlood() {
		reply.FloodPath = append([]byte{}, pkt.Path...) // non-nil even with no hops
	}
	return reply
}
