// Package router provides packet routing and forwarding for MeshCore networks.
//
// The Router sits between transports (MQTT, serial) and application logic,
// making forwarding decisions for every received packet. It handles:
//   - Flood routing: appending this node's hash to the path and re-broadcasting
//   - Direct routing: forwarding packets along a specified path of node hashes
//   - Deduplication: preventing duplicate packet processing via circular hash tables
//   - Multipart reassembly: combining fragmented packets before dispatch
//   - Transport code validation: dropping packets with unrecognized region codes
//   - ACK forwarding: creating new ACK packets when relaying direct-routed ACKs
//   - TRACE forwarding: hop-by-hop path tracing with SNR collection
//   - Send queue: priority-ordered outbound packet queue with optional delay
//
// This corresponds to the firmware's Mesh class (src/Mesh.cpp).
package router

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/dedupe"
	"github.com/kabili207/meshcore-go/core/multipart"
	"github.com/kabili207/meshcore-go/transport"
)

const (
	// DefaultMaxFloodHops is the maximum number of flood hops before a packet is dropped.
	DefaultMaxFloodHops = codec.MaxPathSize // 64

	// DefaultMaxUnscopedFloodHops is the default hop limit for unscoped flood packets.
	DefaultMaxUnscopedFloodHops = 64

	// DefaultMaxAdvertFloodHops is the default hop limit for flooded ADVERT packets.
	DefaultMaxAdvertFloodHops = 8

	// DefaultDrainInterval is the default interval for the send queue drain loop.
	DefaultDrainInterval = 10 * time.Millisecond

	// PathSendDelay is the delay before sending PATH packets. This gives
	// the original flood packet time to propagate before the response follows.
	// Firmware: PATH_RETURN_DELAY = 300ms.
	PathSendDelay = 300 * time.Millisecond

	// Reply delays from firmware. A reply waits so the requester's radio has
	// switched back to receive, which matters when a transport bridges to RF.
	//
	// ServerResponseDelay is firmware's SERVER_RESPONSE_DELAY, for responses to
	// requests and logins.
	ServerResponseDelay = 300 * time.Millisecond
	// TxtAckDelay is firmware's TXT_ACK_DELAY, for ACKs of text messages.
	TxtAckDelay = 200 * time.Millisecond
	// MultiAckSpacing separates redundant multipart ACK copies and the ACK
	// that follows them.
	MultiAckSpacing = 300 * time.Millisecond

	// Send priorities matching firmware conventions.
	PriorityDirect      = 0 // Highest: direct-routed traffic
	PriorityFloodData   = 1 // Flood data, ACKs
	PriorityFloodPath   = 2 // Flood PATH packets
	PriorityFloodAdvert = 3 // Lowest for outbound: ADVERT packets
	PriorityTrace       = 5 // TRACE forwarding
)

// PacketHandler is called by the router when a packet is received that should
// be processed by the application layer. The handler runs synchronously before
// any forwarding decision — it may call pkt.MarkDoNotRetransmit() to suppress
// flood forwarding.
type PacketHandler func(pkt *codec.Packet, src transport.PacketSource)

// PacketMonitor is called for every valid reception BEFORE deduplication,
// regardless of routing decisions. Unlike PacketHandler, it fires for all
// packets including those that are only forwarded (e.g., direct-routed packets
// transiting this node) AND including duplicate copies of a flood that arrived
// via different paths. Observer/telemetry systems need visibility into every
// physical reception, so the path-blind dedup gate must not hide duplicates
// from them (it still gates forwarding and application processing).
//
// The monitor must not modify the packet. It runs synchronously on the
// serialized receive path, so it should return quickly or dispatch work to a
// goroutine.
type PacketMonitor func(pkt *codec.Packet, src transport.PacketSource)

// Config configures a Router.
type Config struct {
	// SelfID is this node's identity. Its Hash() (first byte of public key)
	// is used for path matching during direct routing and appended to paths
	// during flood forwarding.
	SelfID core.MeshCoreID

	// ForwardPackets enables packet forwarding (repeater mode).
	// When false (default), the router processes packets addressed to this node
	// but does not relay flood or direct traffic for other nodes.
	// This is equivalent to the firmware's allowPacketForward().
	ForwardPackets bool

	// MaxFloodHops limits how far flood packets can propagate through this node.
	// Packets with hop count >= MaxFloodHops are not forwarded.
	// Default: 64 (MaxPathSize).
	MaxFloodHops int

	// MaxUnscopedFloodHops limits how far unscoped flood packets (RouteTypeFlood,
	// or RouteTypeTransportFlood with transport code 0) propagate. Scoped flood
	// is not affected. Firmware's flood.max.unscoped.
	// Default: 64.
	MaxUnscopedFloodHops int

	// MaxAdvertFloodHops limits how far flooded ADVERT packets propagate, to curb
	// advert storms. Firmware's flood.max.advert. Default: 8.
	MaxAdvertFloodHops int

	// PathHashMode controls the hash size used when originating flood packets.
	// 0 = 1-byte hashes (default, backward-compatible), 1 = 2-byte, 2 = 3-byte.
	PathHashMode uint8

	// TxDelayFactor and DirectTxDelayFactor set the random wait before
	// relaying a flood or direct packet: up to 5 x airtime x factor, firmware's
	// txdelay and direct.txdelay (0-2). Neighbors relaying the same packet
	// then don't transmit over each other once a transport bridges to RF.
	// Default: 0, no wait. Firmware's repeater uses 0.5 and 0.3.
	TxDelayFactor       float64
	DirectTxDelayFactor float64

	// Radio is the LoRa setup of the mesh, used to estimate airtime for the
	// relay delays. Default: DefaultRadioParams.
	Radio RadioParams

	// ExtraAckTransmits is how many multipart ACK copies to send ahead of a
	// forwarded direct ACK, firmware's multi.acks. Default: 0.
	ExtraAckTransmits int

	// LoopDetect sets the loop detection level for flood forwarding.
	// 0 = off (default), 1 = minimal, 2 = moderate, 3 = strict.
	// When enabled, packets with too many self-hash occurrences in the
	// path are dropped before forwarding.
	LoopDetect int

	// AirtimeFactor caps this node's transmit duty cycle at 1/(1+AirtimeFactor),
	// firmware's af. Default: 0, no cap. See SetAirtimeFactor.
	AirtimeFactor float64

	// DrainInterval is how often the queue drain goroutine checks for ready
	// packets. Default: 10ms. Only used when Start() is called.
	DrainInterval time.Duration

	// ValidateTransportCode is called for packets that include transport codes.
	// If non-nil, it must return true for the packet to be processed.
	//
	// If nil, packets with transport codes pass through without validation.
	// This is the correct default for a companion/client node: like the
	// firmware companion, it accepts scoped traffic and simply processes
	// whatever is addressed to it. A repeater that forwards scoped floods must
	// set this (e.g. via NewTransportCodeValidator) so that packets whose code
	// matches no configured region are dropped, matching the firmware's
	// allowPacketForward() where an unmatched TRANSPORT_FLOOD is not relayed.
	ValidateTransportCode TransportCodeValidator

	// SendScope, when non-null, overrides the scope of outbound flood traffic
	// (see SendFloodScoped / SendFloodPathScoped). When null, that traffic uses
	// the region map's default region, or goes un-scoped without one. Mirrors
	// the companion firmware's send_scope. Default: null key.
	SendScope TransportKey

	// Deprecated: set the default region instead (RegionMap.SetDefaultRegion,
	// or "region default" on the CLI), as firmware does. DefaultReplyScope is
	// still used when no default region is set, and will be removed.
	//
	// DefaultReplyScope is the fallback scope for a flooded reply whose request
	// scope cannot be determined: the request arrived DIRECT (no transport
	// codes), or its code matched no configured region. Without it such a reply
	// goes out un-scoped and is dropped at hop 0 by any repeater running
	// flood.max.unscoped=0. Mirrors the firmware's default_scope.
	//
	// A reply to a request that arrived on a known scope always mirrors that
	// scope instead, and a request that was deliberately un-scoped is answered
	// un-scoped. A RegionMap default region ("region default") takes precedence,
	// and SendScope is used when both are unset. See ResolveReplyScope.
	DefaultReplyScope TransportKey

	// RegionMap, when set, applies region policy to flood forwarding: a scoped
	// TRANSPORT_FLOOD is forwarded only if it matches a flood-permitting region,
	// and an unscoped FLOOD is forwarded only if the wildcard region permits
	// flood (letting a repeater run region-only). This is the repeater-side
	// analog of the firmware's region_map and gates forwarding only, not
	// reception or dispatch. It is independent of ValidateTransportCode, which
	// is a pre-dispatch hard filter.
	//
	// The map is read on the receive path and is not internally synchronized;
	// callers that edit it while routing is active must synchronize those edits.
	RegionMap *RegionMap

	// Logger for routing events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// settings are the Config fields a setter can change while the router runs
// (the repeater CLI edits them live). Each value is immutable once stored.
// Read them through r.settings(), never r.cfg, and take one snapshot per
// decision so a packet never mixes old and new values.
type settings struct {
	PathHashMode         uint8
	LoopDetect           int
	TxDelayFactor        float64
	DirectTxDelayFactor  float64
	Radio                RadioParams
	ExtraAckTransmits    int
	MaxFloodHops         int
	MaxUnscopedFloodHops int
	MaxAdvertFloodHops   int
	ForwardPackets       bool
	RegionMap            *RegionMap
	RegionNoForwardGate  bool
	DefaultScope         TransportKey // derived from RegionMap, see RefreshDefaultScope
	AirtimeFactor        float64
}

// Router handles packet routing and forwarding for a MeshCore node.
type Router struct {
	cfg Config // the settings fields are stale after New; see settings

	set   atomic.Pointer[settings]
	setMu sync.Mutex // serializes setters' copy-modify-store

	log      *slog.Logger
	dedup    *dedupe.PacketDeduplicator
	queue    *SendQueue
	counters RouterCounters

	// recvMu serializes the transport-facing receive path. The whole
	// HandlePacket pipeline (dedup, TRACE, room/region handlers, multipart
	// reassembly) assumes single-threaded access, but transports can deliver
	// concurrently: the MQTT transport uses OrderMatters(false), and multiple
	// transports (MQTT + serial) deliver from independent goroutines. This lock
	// is taken only at the transport entry wrapper in AddTransport, so the
	// internal recursive HandlePacket call in handleMultipart does not deadlock.
	// It is separate from mu (which guards config/handler fields and is taken
	// inside the receive path) to avoid re-entrant locking.
	recvMu sync.Mutex

	mu         sync.RWMutex
	transports []transportEntry
	onPacket   PacketHandler
	onMonitor  PacketMonitor

	cancel    context.CancelFunc
	drainDone chan struct{}
	started   bool

	// randIntN draws the relay delays; tests replace it to make them exact.
	randIntN func(n int) int
}

type transportEntry struct {
	transport transport.Transport
	source    transport.PacketSource
}

// New creates a Router with the given configuration.
func New(cfg Config) *Router {
	if cfg.MaxFloodHops <= 0 {
		cfg.MaxFloodHops = DefaultMaxFloodHops
	}
	if cfg.MaxUnscopedFloodHops <= 0 {
		cfg.MaxUnscopedFloodHops = DefaultMaxUnscopedFloodHops
	}
	if cfg.MaxAdvertFloodHops <= 0 {
		cfg.MaxAdvertFloodHops = DefaultMaxAdvertFloodHops
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if cfg.Radio == (RadioParams{}) {
		cfg.Radio = DefaultRadioParams
	}

	r := &Router{
		cfg:      cfg,
		log:      logger.WithGroup("router"),
		dedup:    dedupe.New(),
		queue:    NewSendQueue(),
		randIntN: rand.IntN,
	}
	r.set.Store(&settings{
		PathHashMode:         cfg.PathHashMode,
		LoopDetect:           cfg.LoopDetect,
		TxDelayFactor:        cfg.TxDelayFactor,
		DirectTxDelayFactor:  cfg.DirectTxDelayFactor,
		Radio:                cfg.Radio,
		ExtraAckTransmits:    cfg.ExtraAckTransmits,
		MaxFloodHops:         cfg.MaxFloodHops,
		MaxUnscopedFloodHops: cfg.MaxUnscopedFloodHops,
		MaxAdvertFloodHops:   cfg.MaxAdvertFloodHops,
		ForwardPackets:       cfg.ForwardPackets,
		RegionMap:            cfg.RegionMap,
		DefaultScope:         defaultScopeOf(cfg.RegionMap),
		AirtimeFactor:        max(cfg.AirtimeFactor, 0),
	})
	return r
}

// settings returns the current runtime settings. The result must not be
// modified.
func (r *Router) settings() *settings {
	return r.set.Load()
}

// updateSettings applies fn to a copy of the settings and publishes it.
func (r *Router) updateSettings(fn func(*settings)) {
	r.setMu.Lock()
	defer r.setMu.Unlock()
	s := *r.set.Load()
	fn(&s)
	r.set.Store(&s)
}

// Start begins the queue drain goroutine. Packets pushed to the queue will
// be sent when ready. If Start is never called, enqueue falls back to
// synchronous sending.
func (r *Router) Start(ctx context.Context) {
	interval := r.cfg.DrainInterval
	if interval <= 0 {
		interval = DefaultDrainInterval
	}
	ctx, r.cancel = context.WithCancel(ctx)
	r.drainDone = make(chan struct{})
	r.started = true
	go r.drainLoop(ctx, interval)
}

// Stop cancels the drain goroutine and waits for it to finish.
func (r *Router) Stop() {
	if r.cancel != nil {
		r.cancel()
		<-r.drainDone
		r.cancel = nil
		r.started = false
	}
}

// drainLoop pops ready packets from the send queue and sends them.
func (r *Router) drainLoop(ctx context.Context, interval time.Duration) {
	defer close(r.drainDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var gate txGate
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.drainReady(&gate)
		}
	}
}

// drainReady sends every packet that is ready and that the transmit gate lets
// through.
func (r *Router) drainReady(gate *txGate) {
	for r.queue.HasReady() {
		set := r.settings()
		ok, cadTimeout := gate.ready(time.Now(), set.AirtimeFactor, set.Radio.Airtime(maxTransUnit), r.channelBusy)
		if !ok {
			return
		}
		if cadTimeout {
			r.log.Warn("channel busy too long, sending anyway", "busy_for", CADMaxBusy)
		}
		entry := r.queue.Pop()
		if entry == nil {
			return
		}
		if entry.SendToAll {
			r.broadcastToAllTransports(entry.Packet)
		} else {
			r.broadcastToTransports(entry.Packet, entry.ExcludeSource)
		}
		r.notifyMonitor(entry.Packet, transport.PacketSourceLocal)
		gate.charge(time.Now(), set.AirtimeFactor, packetAirtime(set.Radio, entry.Packet))
	}
}

// enqueue adds a packet to the send queue if the drain goroutine is running,
// otherwise sends synchronously.
func (r *Router) enqueue(pkt *codec.Packet, priority uint8, delay time.Duration, excludeSource transport.PacketSource, sendToAll bool) {
	if !r.started {
		if sendToAll {
			r.broadcastToAllTransports(pkt)
		} else {
			r.broadcastToTransports(pkt, excludeSource)
		}
		r.notifyMonitor(pkt, transport.PacketSourceLocal)
		return
	}
	r.queue.Push(pkt, priority, delay, excludeSource, sendToAll)
}

// SetPacketHandler sets the callback for packets that should be processed by
// the application layer. The handler is called synchronously during HandlePacket
// before forwarding decisions are made. The handler may call
// pkt.MarkDoNotRetransmit() to suppress flood forwarding of the packet.
func (r *Router) SetPacketHandler(fn PacketHandler) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onPacket = fn
}

// SetPacketMonitor sets a monitor callback that fires for every valid reception
// before deduplication, regardless of routing. This includes packets that are
// only forwarded through this node, never reach the application handler, or are
// duplicate copies of a flood heard via different paths. Useful for
// observer/telemetry systems that must see every physical reception.
func (r *Router) SetPacketMonitor(fn PacketMonitor) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onMonitor = fn
}

// GetPathHashMode returns the current path hash mode (0, 1, or 2).
func (r *Router) GetPathHashMode() uint8 {
	return r.settings().PathHashMode
}

// SetPathHashMode updates the path hash mode used when originating floods.
func (r *Router) SetPathHashMode(mode uint8) {
	r.updateSettings(func(s *settings) { s.PathHashMode = mode })
}

// GetLoopDetect returns the current loop detection level.
func (r *Router) GetLoopDetect() int {
	return r.settings().LoopDetect
}

// SetLoopDetect updates the loop detection level.
func (r *Router) SetLoopDetect(level int) {
	r.updateSettings(func(s *settings) { s.LoopDetect = level })
}

// GetTxDelayFactor returns the flood relay delay factor (firmware txdelay).
func (r *Router) GetTxDelayFactor() float64 { return r.settings().TxDelayFactor }

// SetTxDelayFactor sets the flood relay delay factor (firmware txdelay).
func (r *Router) SetTxDelayFactor(f float64) {
	r.updateSettings(func(s *settings) { s.TxDelayFactor = f })
}

// GetDirectTxDelayFactor returns the direct relay delay factor (firmware
// direct.txdelay).
func (r *Router) GetDirectTxDelayFactor() float64 { return r.settings().DirectTxDelayFactor }

// SetDirectTxDelayFactor sets the direct relay delay factor (firmware
// direct.txdelay).
func (r *Router) SetDirectTxDelayFactor(f float64) {
	r.updateSettings(func(s *settings) { s.DirectTxDelayFactor = f })
}

// SetRadio sets the radio setup used to estimate airtime for relay delays. A
// zero value restores DefaultRadioParams.
func (r *Router) SetRadio(p RadioParams) {
	if p == (RadioParams{}) {
		p = DefaultRadioParams
	}
	r.updateSettings(func(s *settings) { s.Radio = p })
}

// Radio returns the radio setup used to estimate airtime.
func (r *Router) Radio() RadioParams { return r.settings().Radio }

// SetExtraAckTransmits sets how many multipart copies go ahead of a forwarded
// direct ACK (firmware multi.acks).
func (r *Router) SetExtraAckTransmits(n int) {
	r.updateSettings(func(s *settings) { s.ExtraAckTransmits = max(n, 0) })
}

// GetMaxFloodHops returns the maximum flood hop count before packets are dropped.
func (r *Router) GetMaxFloodHops() int {
	return r.settings().MaxFloodHops
}

// SetMaxFloodHops updates the maximum flood hop count. A negative value restores
// the default, and 0 forwards none, as in firmware.
func (r *Router) SetMaxFloodHops(n int) {
	if n < 0 {
		n = DefaultMaxFloodHops
	}
	r.updateSettings(func(s *settings) { s.MaxFloodHops = n })
}

// GetMaxUnscopedFloodHops returns the hop limit for unscoped flood packets.
func (r *Router) GetMaxUnscopedFloodHops() int {
	return r.settings().MaxUnscopedFloodHops
}

// SetMaxUnscopedFloodHops updates the unscoped flood hop limit. A negative value
// restores the default, and 0 forwards none, as in firmware.
func (r *Router) SetMaxUnscopedFloodHops(n int) {
	if n < 0 {
		n = DefaultMaxUnscopedFloodHops
	}
	r.updateSettings(func(s *settings) { s.MaxUnscopedFloodHops = n })
}

// GetMaxAdvertFloodHops returns the hop limit for flooded ADVERT packets.
func (r *Router) GetMaxAdvertFloodHops() int {
	return r.settings().MaxAdvertFloodHops
}

// SetMaxAdvertFloodHops updates the flooded ADVERT hop limit. A negative value
// restores the default, and 0 forwards none, as in firmware.
func (r *Router) SetMaxAdvertFloodHops(n int) {
	if n < 0 {
		n = DefaultMaxAdvertFloodHops
	}
	r.updateSettings(func(s *settings) { s.MaxAdvertFloodHops = n })
}

// GetForwardPackets reports whether packet forwarding is enabled.
func (r *Router) GetForwardPackets() bool {
	return r.settings().ForwardPackets
}

// SetForwardPackets enables or disables packet forwarding.
func (r *Router) SetForwardPackets(enabled bool) {
	r.updateSettings(func(s *settings) { s.ForwardPackets = enabled })
}

// SetRegionMap sets (or clears, with nil) the region policy used for flood
// forwarding. See Config.RegionMap for the concurrency contract.
func (r *Router) SetRegionMap(rm *RegionMap) {
	r.updateSettings(func(s *settings) {
		s.RegionMap = rm
		s.DefaultScope = defaultScopeOf(rm)
	})
}

// SetRegionGatesForward sets whether the region map limits flood forwarding,
// which it does by default. Firmware's room server keeps a region map for
// scopes but forwards regardless of it.
func (r *Router) SetRegionGatesForward(enabled bool) {
	r.updateSettings(func(s *settings) { s.RegionNoForwardGate = !enabled })
}

// RegionMap returns the configured region policy, or nil.
func (r *Router) RegionMap() *RegionMap {
	return r.settings().RegionMap
}

// notifyMonitor calls the packet monitor callback if one is set.
func (r *Router) notifyMonitor(pkt *codec.Packet, src transport.PacketSource) {
	r.mu.RLock()
	monitor := r.onMonitor
	r.mu.RUnlock()
	if monitor != nil {
		monitor(pkt, src)
	}
}

// AddTransport registers a transport with the router. The router installs
// itself as the transport's packet handler so that incoming packets are
// automatically routed through HandlePacket.
func (r *Router) AddTransport(t transport.Transport, source transport.PacketSource) {
	r.mu.Lock()
	r.transports = append(r.transports, transportEntry{transport: t, source: source})
	r.mu.Unlock()

	t.SetPacketHandler(func(pkt *codec.Packet, src transport.PacketSource) {
		// Serialize the receive path across all transports and any concurrent
		// per-message delivery goroutines. The internal recursion in
		// handleMultipart calls HandlePacket directly (already under this lock),
		// so it must not be re-acquired there.
		r.recvMu.Lock()
		defer r.recvMu.Unlock()
		r.HandlePacket(pkt, src)
	})
}

// WithReceiveLock runs fn while holding the lock that serializes received
// packets, so periodic work can touch state the packet handlers own. fn must not
// deliver a packet back into this router synchronously.
func (r *Router) WithReceiveLock(fn func()) {
	r.recvMu.Lock()
	defer r.recvMu.Unlock()
	fn()
}

// Counters returns a pointer to the router's packet counters.
func (r *Router) Counters() *RouterCounters { return &r.counters }

// Loopback handles pkt as if it had just been received, even if it was seen
// before, like firmware's _pendingLoopback.
func (r *Router) Loopback(pkt *codec.Packet) {
	r.dedup.Forget(pkt)
	r.HandlePacket(pkt, transport.PacketSourceLocal)
}

// HandlePacket is the main routing entry point. It processes an incoming packet,
// dispatches it to the application callback, and makes forwarding decisions.
//
// This corresponds to the firmware's Mesh::onRecvPacket() + routeRecvPacket().
func (r *Router) HandlePacket(pkt *codec.Packet, src transport.PacketSource) {
	r.handlePacket(pkt, src, 0, false)
}

// handlePacket is HandlePacket with an extra wait for a forwarded ACK, used
// when handleMultipart feeds a multipart ACK's inner ACK back in. inner marks
// that ACK, which the monitor already saw as the MULTIPART it arrived in.
func (r *Router) handlePacket(pkt *codec.Packet, src transport.PacketSource, ackDelay time.Duration, inner bool) {
	// Gate 1: version check
	if pkt.PayloadVersion() > codec.PayloadVer1 {
		r.log.Debug("dropping packet with unsupported version",
			"version", pkt.PayloadVersion())
		return
	}

	// Gate 1.5: transport code validation (before dedup so rejected packets
	// don't consume dedup slots)
	if !isUnscoped(pkt) && r.cfg.ValidateTransportCode != nil {
		if !r.cfg.ValidateTransportCode(pkt) {
			r.log.Debug("dropping packet with unrecognized transport code",
				"code0", pkt.TransportCodes[0],
				"code1", pkt.TransportCodes[1])
			return
		}
	}

	r.counters.PacketsRecv.Add(1)
	if !inner {
		// Firmware counts every reception here, duplicates included.
		if pkt.IsFlood() {
			r.counters.RecvFlood.Add(1)
		} else {
			r.counters.RecvDirect.Add(1)
		}
	}

	// Monitor hook: fires for every valid reception BEFORE dedup, regardless of
	// routing decisions. Observers must see every physical reception, including
	// duplicate copies of a flood that arrived via different paths (the dedup
	// hash is path-blind by design, so it would otherwise collapse them). This
	// matches the firmware, which captures at logRx/logRxRaw before hasSeen().
	// Only the version and transport-code gates run ahead of this, since those
	// reject malformed or foreign-scoped packets that never should be reported.
	if !inner {
		r.notifyMonitor(pkt, src)
	}

	// Gate 2: multipart reassembly
	if pkt.PayloadType() == codec.PayloadTypeMultipart {
		r.handleMultipart(pkt, src)
		return
	}

	// Gate 3: TRACE, which firmware handles only when direct. Its Path[] holds
	// SNR values, and its dedup hash includes PathLen, so each hop is distinct.
	if pkt.PayloadType() == codec.PayloadTypeTrace {
		if pkt.IsDirect() {
			r.handleTrace(pkt, src)
		}
		return
	}

	// Gate 4: discovery CONTROL (high bit set) is zero-hop direct only and is
	// never relayed.
	if isDiscoveryControl(pkt) {
		if pkt.IsDirect() && pkt.HopCount() == 0 && !r.seen(pkt) {
			r.dispatchToApp(pkt, src)
		}
		return
	}

	// Gate 5: direct routing with path. This dedups only once we are the next
	// hop (see handleDirectForward).
	if pkt.IsDirect() && pkt.HopCount() > 0 {
		r.handleDirectForward(pkt, src, ackDelay)
		return
	}

	// Gate 6: zero-hop direct and flood packets. Firmware drops malformed
	// packets and types it doesn't handle before they reach dedup.
	if !receivable(pkt) || r.seen(pkt) {
		return
	}
	r.dispatchToApp(pkt, src)
	// A multipart ACK is never relayed as a flood (firmware leaves it unrouted).
	if pkt.IsFlood() && !inner {
		// The app may have called MarkDoNotRetransmit while handling it.
		r.routeFloodForward(pkt, src)
	}
}

// seen records pkt in the dedup table and reports whether it was already there,
// counting the duplicate.
func (r *Router) seen(pkt *codec.Packet) bool {
	if !r.dedup.HasSeen(pkt) {
		return false
	}
	if pkt.IsFlood() {
		r.counters.FloodDups.Add(1)
	} else {
		r.counters.DirectDups.Add(1)
	}
	return true
}

func isDiscoveryControl(pkt *codec.Packet) bool {
	return pkt.PayloadType() == codec.PayloadTypeControl && len(pkt.Payload) > 0 && pkt.Payload[0]&0x80 != 0
}

// receivable applies firmware's per-type checks for zero-hop direct and flood
// packets (Mesh::onRecvPacket): minimum lengths, RAW_CUSTOM only when direct,
// and nothing for CONTROL or unknown types.
func receivable(pkt *codec.Packet) bool {
	n := len(pkt.Payload)
	switch pkt.PayloadType() {
	case codec.PayloadTypeAck:
		return n >= codec.AckSize
	case codec.PayloadTypePath, codec.PayloadTypeReq, codec.PayloadTypeResponse, codec.PayloadTypeTxtMsg:
		return n > 4 // dest, src, 2-byte MAC
	case codec.PayloadTypeAnonReq:
		return n > 35 // dest, 32-byte key, 2-byte MAC
	case codec.PayloadTypeGrpTxt, codec.PayloadTypeGrpData:
		return n > 3 // channel hash, 2-byte MAC
	case codec.PayloadTypeAdvert:
		return n >= codec.AdvertMinSize
	case codec.PayloadTypeRawCustom:
		return pkt.IsDirect()
	}
	return false
}

// handleMultipart processes a MULTIPART packet. Firmware uses MULTIPART only for
// ACKs, and each packet is self-contained: payload[0] = (remaining<<4)|inner_type
// and payload[1:] is a complete inner packet payload. `remaining` is a redundancy
// hint (how many more copies the sender will emit), NOT a fragment index — the
// fragments are not concatenated. We reconstruct the inner packet and feed it back
// through HandlePacket so it is deduplicated and handled like a regular ACK (which
// also forwards it when it arrived on a direct path). See firmware Mesh.cpp
// PAYLOAD_TYPE_MULTIPART handling and forwardMultipartDirect().
func (r *Router) handleMultipart(pkt *codec.Packet, src transport.PacketSource) {
	frag, err := multipart.ParseFragment(pkt.Payload)
	if err != nil {
		r.log.Debug("failed to parse multipart fragment", "error", err)
		return
	}

	// Only ACK is defined as an inner type today (firmware treats others as
	// future work). Guarding also prevents re-dispatch recursion.
	if frag.InnerType != codec.PayloadTypeAck {
		r.log.Debug("ignoring non-ACK multipart", "innerType", frag.InnerType)
		return
	}

	inner := &codec.Packet{
		Header: (pkt.PayloadVersion() << codec.PHVerShift) |
			(frag.InnerType << codec.PHTypeShift) | pkt.RouteType(),
		TransportCodes: pkt.TransportCodes,
		PathLen:        pkt.PathLen,
		PathHashSize:   pkt.PathHashSize,
		Path:           append([]byte(nil), pkt.Path...),
		Payload:        frag.Data,
		SNR:            pkt.SNR,
	}
	// Relaying waits for the copies still on their way, 300ms apart
	// (firmware forwardMultipartDirect).
	r.handlePacket(inner, src, time.Duration(frag.Remaining+1)*MultiAckSpacing, true)
}

// handleDirectForward processes a direct-routed packet with hop count >= 1.
// ackDelay adds to the wait before a forwarded ACK.
func (r *Router) handleDirectForward(pkt *codec.Packet, src transport.PacketSource, ackDelay time.Duration) {
	// Early ACK receive: resolve any direct ACK we hear, even if we are not the
	// next hop and even if forwarding is disabled. Firmware calls onAckRecv before
	// the next-hop / allowPacketForward checks, so a node that merely overhears an
	// ACK routed through a neighbor can resolve its own pending ACK early.
	if pkt.PayloadType() == codec.PayloadTypeAck && len(pkt.Payload) >= codec.AckSize && !r.dedup.WasSeen(pkt) {
		r.dispatchToApp(pkt, src)
	}

	info := pkt.PathInfo()
	hashSize := int(info.HashSize)

	// Check if we are the next hop (first hashSize bytes of path)
	if len(pkt.Path) < hashSize {
		return
	}
	if !r.cfg.SelfID.IsHashMatch(pkt.Path[:hashSize]) {
		// Not our hop — drop (an ACK was already resolved above)
		return
	}

	set := r.settings()
	if !set.ForwardPackets {
		// We match, but forwarding is disabled — drop
		return
	}
	// Only now does firmware dedup: the hash ignores the path, so marking a
	// copy we merely overheard would drop the relay when it reaches us.
	if r.seen(pkt) {
		return
	}

	// Firmware computes the delay before removing itself from the path.
	delay := r.retransmitDelay(pkt, set.Radio, set.DirectTxDelayFactor)

	// ACK special case: already resolved above; forward a fresh copy at highest
	// priority.
	if pkt.PayloadType() == codec.PayloadTypeAck {
		removeSelfFromPath(pkt)
		r.forwardAck(pkt, delay+ackDelay)
		return
	}

	// Remove ourselves from the path
	removeSelfFromPath(pkt)

	if pkt.HopCount() == 0 {
		// We were the last relay hop. The next node to receive this is the
		// final destination (identified by dest_hash in the payload, not path).
		// Forward it out with empty path.
	}

	r.enqueue(pkt, PriorityDirect, delay, src, false)
}

// forwardAck creates a new ACK packet from the forwarded packet's payload
// and queues it at the highest priority. This matches the firmware's
// routeDirectRecvAcks() behavior where new packets are created rather than
// retransmitting the original.
//
// The full payload is copied verbatim. Since v1.16 plain text-message ACKs are
// 6 bytes (hash + attempt + random); truncating to the 4-byte hash would both
// drop those bytes and change the packet hash used for deduplication along the
// path.
//
// After delay, the ExtraAckTransmits multipart copies go first, MultiAckSpacing
// apart, then the ACK, as firmware's routeDirectRecvAcks sends them.
func (r *Router) forwardAck(pkt *codec.Packet, delay time.Duration) {
	if len(pkt.Payload) < codec.AckSize {
		return
	}

	// Firmware builds fresh packets with createAck, so transport codes are
	// dropped and the route is plain DIRECT.
	ackPkt := &codec.Packet{
		Header:       (codec.PayloadTypeAck << codec.PHTypeShift) | codec.RouteTypeDirect,
		PathLen:      pkt.PathLen,
		PathHashSize: pkt.PathHashSize,
		Path:         append([]byte(nil), pkt.Path...),
		Payload:      append([]byte(nil), pkt.Payload...),
	}

	for extra := r.settings().ExtraAckTransmits; extra > 0; extra-- {
		mp := &codec.Packet{
			Header:       (codec.PayloadTypeMultipart << codec.PHTypeShift) | codec.RouteTypeDirect,
			PathLen:      pkt.PathLen,
			PathHashSize: pkt.PathHashSize,
			Path:         append([]byte(nil), pkt.Path...),
			Payload:      codec.BuildMultipartPayload(uint8(extra), codec.PayloadTypeAck, pkt.Payload),
		}
		r.enqueue(mp, PriorityDirect, delay, 0, true)
		delay += MultiAckSpacing
	}
	r.enqueue(ackPkt, PriorityDirect, delay, 0, true)
}

// retransmitDelay picks the random wait before relaying pkt: 0 to 5t, where t
// is the packet's airtime scaled by factor (firmware getRetransmitDelay and
// getDirectRetransmitDelay). Call it with our hash already in a flood's path,
// or still in a direct packet's path, as firmware does.
func (r *Router) retransmitDelay(pkt *codec.Packet, radio RadioParams, factor float64) time.Duration {
	if factor <= 0 {
		return 0
	}
	airtime := radio.Airtime(len(pkt.Path) + len(pkt.Payload) + 2)
	t := int(float64(airtime.Milliseconds()) * factor)
	return time.Duration(r.randIntN(5*t+1)) * time.Millisecond
}

// RetransmitDelay is the random flood relay wait for pkt (see TxDelayFactor).
// Firmware also uses it, widened, for replies that several nodes send at once,
// such as discovery responses.
func (r *Router) RetransmitDelay(pkt *codec.Packet) time.Duration {
	set := r.settings()
	return r.retransmitDelay(pkt, set.Radio, set.TxDelayFactor)
}

// routeFloodForward decides whether to re-broadcast a flood packet.
// This corresponds to the firmware's Mesh::routeRecvPacket().
func (r *Router) routeFloodForward(pkt *codec.Packet, src transport.PacketSource) {
	set := r.settings()
	if !set.ForwardPackets {
		return
	}
	if pkt.IsMarkedDoNotRetransmit() {
		return
	}

	info := pkt.PathInfo()
	if int(info.HopCount)+1 > set.MaxFloodHops {
		return
	}
	// Our hash must still fit in the path, and the count in its 6 bits.
	if (int(info.HopCount)+1)*int(info.HashSize) > codec.MaxPathSize || int(info.HopCount)+1 > codec.MaxHopCount {
		return
	}
	// Tiered flood caps (firmware flood.max.unscoped / flood.max.advert).
	// These mirror the >= semantics of the MaxFloodHops check above.
	if isUnscoped(pkt) && int(info.HopCount)+1 > set.MaxUnscopedFloodHops {
		return
	}
	if pkt.PayloadType() == codec.PayloadTypeAdvert && int(info.HopCount)+1 > set.MaxAdvertFloodHops {
		return
	}

	// Region policy: drop floods the RegionMap does not permit forwarding.
	if !set.RegionNoForwardGate && !regionAllowsFlood(set.RegionMap, pkt) {
		return
	}

	if set.LoopDetect > LoopDetectOff {
		selfHash := r.cfg.SelfID.HashN(int(info.HashSize))
		if detectLoop(pkt.Path, selfHash, int(info.HashSize), set.LoopDetect) {
			return
		}
	}

	// Clone the packet before modifying path for forwarding.
	// The original was already dispatched to the app.
	fwd := pkt.Clone()

	// Append our N-byte hash to the path
	selfHash := r.cfg.SelfID.HashN(int(info.HashSize))
	fwd.Path = append(fwd.Path, selfHash...)

	// Update wire byte: same mode, hop count + 1
	newInfo := codec.PathInfo{HashSize: info.HashSize, HopCount: info.HopCount + 1}
	fwd.PathLen = newInfo.ToWireByte()

	// Firmware uses hop count as priority for flood forwarding:
	// closer sources get lower (better) priority.
	r.enqueue(fwd, uint8(newInfo.HopCount), r.retransmitDelay(fwd, set.Radio, set.TxDelayFactor), src, false)
}

// regionAllowsFlood applies the RegionMap policy to a flood packet's forwarding
// decision, mirroring the firmware's filterRecvFloodPacket + allowPacketForward:
// a scoped TRANSPORT_FLOOD is forwarded only if it matches a flood-permitting
// region, and an unscoped FLOOD is forwarded only if the wildcard permits flood.
// With no RegionMap configured, all floods are allowed.
func regionAllowsFlood(rm *RegionMap, pkt *codec.Packet) bool {
	if rm == nil {
		return true
	}
	if !isUnscoped(pkt) {
		return rm.FindMatch(pkt, RegionDenyFlood) != nil
	}
	// Un-scoped (no transport codes, or code 0): gated by the wildcard
	// region's flood flag.
	return rm.Wildcard().Flags&RegionDenyFlood == 0
}

// dispatchToApp calls the registered application packet handler.
func (r *Router) dispatchToApp(pkt *codec.Packet, src transport.PacketSource) {
	r.mu.RLock()
	handler := r.onPacket
	r.mu.RUnlock()

	if handler != nil {
		handler(pkt, src)
	}
}

// broadcastToTransports sends a packet to all registered transports except the
// one identified by excludeSource. This prevents echoing a packet back to the
// transport it arrived on.
func (r *Router) broadcastToTransports(pkt *codec.Packet, excludeSource transport.PacketSource) {
	r.mu.RLock()
	entries := make([]transportEntry, len(r.transports))
	copy(entries, r.transports)
	r.mu.RUnlock()

	for _, entry := range entries {
		if entry.source == excludeSource {
			continue
		}
		if !entry.transport.IsConnected() {
			continue
		}
		if err := entry.transport.SendPacket(pkt); err != nil {
			r.log.Warn("failed to send packet",
				"transport", entry.source, "error", err)
		} else {
			r.counters.PacketsSent.Add(1)
		}
	}
}

// SendFlood prepares and sends a packet in flood mode.
// The path is cleared, the packet is marked as seen (to prevent loopback),
// and it is sent to all connected transports.
func (r *Router) SendFlood(pkt *codec.Packet) {
	// Set flood route type, preserving payload type and version bits
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeFlood

	hashSize := r.settings().PathHashMode + 1
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 0}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = nil

	// Mark before enqueue, so a loop-back copy is recognized as a duplicate.
	r.dedup.MarkSeen(pkt)

	r.counters.SentFlood.Add(1)
	r.enqueue(pkt, floodPriority(pkt), 0, 0, true)
}

// SendRaw queues a packet exactly as given, with no route, path or dedup
// handling, as firmware's Dispatcher::sendPacket does. Priority 0 is highest.
func (r *Router) SendRaw(pkt *codec.Packet, priority uint8) {
	r.enqueue(pkt, priority, 0, 0, true)
}

// SendTrace broadcasts a TRACE packet. TRACE routing is driven by the relay
// hashes embedded in the payload, and PathLen is a raw hop counter (0 at the
// origin) rather than a wire path byte — so unlike other sends the wire path is
// left empty and the counter is zeroed.
func (r *Router) SendTrace(pkt *codec.Packet) {
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeDirect
	pkt.PathLen = 0
	pkt.PathHashSize = r.settings().PathHashMode + 1
	pkt.Path = nil

	r.dedup.MarkSeen(pkt)

	r.counters.SentDirect.Add(1)
	r.enqueue(pkt, PriorityTrace, 0, 0, true)
}

// SetSendScope sets the scope override used by SendFloodScoped and
// SendFloodPathScoped. Pass a key from TransportKeyFromRegion. A null key
// removes the override (equivalent to ClearSendScope), so those sends fall back
// to the default region.
func (r *Router) SetSendScope(key TransportKey) {
	r.mu.Lock()
	r.cfg.SendScope = key
	r.mu.Unlock()
}

// ClearSendScope removes the send scope override.
func (r *Router) ClearSendScope() { r.SetSendScope(TransportKey{}) }

// SendScope returns the send scope override (null key if none).
func (r *Router) SendScope() TransportKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.SendScope
}

// SendFloodScoped sends a flood packet scoped to the SendScope override, or to
// the default region without one. With neither it is identical to SendFlood.
// Otherwise the packet is sent as a TRANSPORT_FLOOD carrying transport codes,
// restricting propagation to repeaters that recognize the region.
//
// This mirrors the firmware's BaseChatMesh::sendFloodScoped(), which routes all
// user-originated flood traffic (messages, ACKs, path returns, responses)
// through the home-region scope. Adverts remain unscoped.
func (r *Router) SendFloodScoped(pkt *codec.Packet) {
	r.sendScopedFlood(pkt, 0)
}

// SendFloodScopedDelayed is SendFloodScoped with the packet held in the send
// queue for delay first. See SendDirectDelayed.
func (r *Router) SendFloodScopedDelayed(pkt *codec.Packet, delay time.Duration) {
	r.sendScopedFlood(pkt, delay)
}

// SendFloodPathScoped is the scoped counterpart of SendFloodPath: a PATH packet
// sent at PriorityFloodPath after PathSendDelay, scoped to the send scope when
// one is set.
func (r *Router) SendFloodPathScoped(pkt *codec.Packet) {
	r.sendScopedFlood(pkt, PathSendDelay)
}

// SendFloodWithKey floods a packet scoped to an already-resolved key, for
// callers that resolved the reply scope earlier (see event.ReplyContext). A
// zero key sends un-scoped.
func (r *Router) SendFloodWithKey(pkt *codec.Packet, key [16]byte) {
	r.SendFloodWithKeyDelayed(pkt, key, 0)
}

// SendFloodWithKeyDelayed is SendFloodWithKey with the packet held in the send
// queue for delay first. See SendDirectDelayed.
func (r *Router) SendFloodWithKeyDelayed(pkt *codec.Packet, key [16]byte, delay time.Duration) {
	r.sendFloodWithScope(pkt, TransportKey(key), delay, 0)
}

// SendFloodPathWithKey is the PATH counterpart of SendFloodWithKey.
func (r *Router) SendFloodPathWithKey(pkt *codec.Packet, key [16]byte) {
	r.SendFloodPathWithKeyDelayed(pkt, key, PathSendDelay)
}

// SendFloodPathWithKeyDelayed is SendFloodPathWithKey with the caller choosing
// the delay instead of PathSendDelay.
func (r *Router) SendFloodPathWithKeyDelayed(pkt *codec.Packet, key [16]byte, delay time.Duration) {
	r.sendFloodWithScope(pkt, TransportKey(key), delay, 0)
}

// sendScopedFlood is the shared implementation for the scoped flood senders.
// With a null scope it produces an ordinary RouteTypeFlood packet; with a scope
// set it produces a RouteTypeTransportFlood packet whose transport_codes[0] is
// the scope's code for this packet and transport_codes[1] is 0 (matching the
// firmware, which reserves [1] as the reply-region hint, currently unused).
func (r *Router) sendScopedFlood(pkt *codec.Packet, delay time.Duration) {
	r.sendFloodWithScope(pkt, r.floodScope(), delay, 0)
}

// floodScope is the scope of this node's own scoped floods: the SendScope
// override, else the default region.
func (r *Router) floodScope() TransportKey {
	if s := r.SendScope(); !s.IsNull() {
		return s
	}
	return r.settings().DefaultScope
}

// sendFloodWithScope is sendScopedFlood with the scope supplied by the caller,
// used by the reply senders to mirror a request's scope instead of this node's
// configured send scope.
// SendFloodReply floods a reply in scope key with the path hash size of the
// request it answers, as firmware's sendFloodReply does, so it can travel the
// way the request came. A hashSize of 0 uses this node's own path hash mode.
func (r *Router) SendFloodReply(pkt *codec.Packet, key [16]byte, hashSize uint8, delay time.Duration) {
	r.sendFloodWithScope(pkt, TransportKey(key), delay, hashSize)
}

// floodPriority is firmware's sendFlood priority: PATH 2, ADVERT 3, else 1.
func floodPriority(pkt *codec.Packet) uint8 {
	switch pkt.PayloadType() {
	case codec.PayloadTypePath:
		return PriorityFloodPath
	case codec.PayloadTypeAdvert:
		return PriorityFloodAdvert
	}
	return PriorityFloodData
}

// directPriority is firmware's sendDirect priority: PATH 1, else 0.
func directPriority(pkt *codec.Packet) uint8 {
	if pkt.PayloadType() == codec.PayloadTypePath {
		return PriorityDirect + 1
	}
	return PriorityDirect
}

func (r *Router) sendFloodWithScope(pkt *codec.Packet, scope TransportKey, delay time.Duration, hashSize uint8) {
	scoped := !scope.IsNull()

	routeType := uint8(codec.RouteTypeFlood)
	if scoped {
		routeType = codec.RouteTypeTransportFlood
	}
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | routeType

	if hashSize == 0 || hashSize > codec.MaxPathHashSize {
		hashSize = r.settings().PathHashMode + 1
	}
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 0}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = nil

	if scoped {
		// Transport codes hash the payload type and payload only, so they are
		// stable regardless of the route-type change above.
		pkt.TransportCodes[0] = scope.CalcTransportCode(pkt)
		pkt.TransportCodes[1] = 0
	}

	// Mark before enqueue, so a loop-back copy is recognized as a duplicate.
	r.dedup.MarkSeen(pkt)

	r.counters.SentFlood.Add(1)
	r.enqueue(pkt, floodPriority(pkt), delay, 0, true)
}

// SendFloodAsRelay floods a packet as though this node had already relayed it
// once: the origin path is seeded with this node's own hash and the hop count
// starts at 1, instead of the empty zero-hop path a normal origin produces.
//
// Downstream nodes then see the packet as having passed through this repeater,
// with subsequent relays appending their hashes as usual. Loop detection keys on
// the self-hash exactly as it would for a genuinely-forwarded packet, so a copy
// that loops back is dropped. Region scoping is applied like SendFloodScoped;
// the transport code hashes only the payload, so seeding the path does not
// change it.
//
// This suits a bridge injecting traffic from another network: the packet did
// pass through this node, so presenting it as a one-hop relay reflects reality
// better than a zero-hop origin (which implies an endpoint device authored it).
func (r *Router) SendFloodAsRelay(pkt *codec.Packet) {
	r.sendFloodAsRelay(pkt, r.floodScope())
}

// SendFloodAsRelayWithKey is SendFloodAsRelay scoped to key instead of the
// router's send scope. A zero key sends un-scoped. Callers that scope each
// packet differently (a bridge with per-channel regions) use it rather than
// changing the router-wide scope around every send.
func (r *Router) SendFloodAsRelayWithKey(pkt *codec.Packet, key [16]byte) {
	r.sendFloodAsRelay(pkt, TransportKey(key))
}

func (r *Router) sendFloodAsRelay(pkt *codec.Packet, scope TransportKey) {
	scoped := !scope.IsNull()

	routeType := uint8(codec.RouteTypeFlood)
	if scoped {
		routeType = codec.RouteTypeTransportFlood
	}
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | routeType

	hashSize := r.settings().PathHashMode + 1
	pkt.PathHashSize = hashSize
	pkt.Path = r.cfg.SelfID.HashN(int(hashSize))
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 1}.ToWireByte()

	if scoped {
		pkt.TransportCodes[0] = scope.CalcTransportCode(pkt)
		pkt.TransportCodes[1] = 0
	}

	// Mark before enqueue, so a loop-back copy is recognized as a duplicate.
	r.dedup.MarkSeen(pkt)

	r.counters.SentFlood.Add(1)
	r.enqueue(pkt, floodPriority(pkt), 0, 0, true)
}

// SendDirect prepares and sends a packet in direct routing mode.
// The path is set to the provided route, and the packet is marked as seen.
func (r *Router) SendDirect(pkt *codec.Packet, path []byte) {
	r.SendDirectDelayed(pkt, path, 0)
}

// SendDirectDelayed is SendDirect with the packet held in the send queue for
// delay first. Firmware delays replies this way so the requester's radio has
// switched back to receive, which matters when a transport bridges to RF. The
// delay only applies once Start has been called; before that, sends are
// synchronous.
func (r *Router) SendDirectDelayed(pkt *codec.Packet, path []byte, delay time.Duration) {
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeDirect

	hashSize := r.settings().PathHashMode + 1
	hopCount := uint8(0)
	if hashSize > 0 && len(path) > 0 {
		hopCount = uint8(len(path) / int(hashSize))
	}
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: hopCount}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = make([]byte, len(path))
	copy(pkt.Path, path)

	r.dedup.MarkSeen(pkt)

	r.counters.SentDirect.Add(1)
	r.enqueue(pkt, directPriority(pkt), delay, 0, true)
}

// SendDirectPath sends pkt along a stored path, given in the form contacts and
// replies keep it: the encoded path_len wire byte and the path bytes. The
// path keeps its own hash size, as firmware's sendDirect does. SendDirect
// assumes this router's PathHashMode, which mislabels a path learned from a
// peer that uses a different hash size, so relays would misread it.
//
// If the path bytes don't match pathLen, which means corrupt state, the packet
// is still sent, encoded with the router's own hash size.
func (r *Router) SendDirectPath(pkt *codec.Packet, pathLen uint8, path []byte, delay time.Duration) {
	info := codec.PathInfoFromWireByte(pathLen)
	if !info.IsValid() || info.ByteLen() != len(path) {
		r.log.Warn("stored path doesn't match its encoded length, using our hash size",
			"path_len", pathLen, "bytes", len(path))
		r.SendDirectDelayed(pkt, path, delay)
		return
	}

	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeDirect
	pkt.PathLen = pathLen
	pkt.PathHashSize = info.HashSize
	pkt.Path = append([]byte(nil), path...)

	r.dedup.MarkSeen(pkt)

	r.counters.SentDirect.Add(1)
	r.enqueue(pkt, directPriority(pkt), delay, 0, true)
}

// SendFloodPath prepares and sends a PATH packet in flood mode with a delay.
// PATH packets use a lower priority than data floods and are delayed to let
// the original request propagate first. This matches the firmware's
// createPathReturn() sending behavior.
func (r *Router) SendFloodPath(pkt *codec.Packet) {
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeFlood

	hashSize := r.settings().PathHashMode + 1
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 0}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = nil

	r.dedup.MarkSeen(pkt)

	r.counters.SentFlood.Add(1)
	r.enqueue(pkt, floodPriority(pkt), PathSendDelay, 0, true)
}

// SendZeroHop prepares and sends a packet as a zero-hop direct packet.
// These packets are not forwarded by relays (path is empty).
func (r *Router) SendZeroHop(pkt *codec.Packet) {
	r.SendZeroHopDelayed(pkt, 0)
}

// SendZeroHopDelayed is SendZeroHop with the packet held in the send queue for
// delay first.
func (r *Router) SendZeroHopDelayed(pkt *codec.Packet, delay time.Duration) {
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeDirect

	hashSize := r.settings().PathHashMode + 1
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 0}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = nil

	r.dedup.MarkSeen(pkt)

	r.counters.SentDirect.Add(1)
	r.enqueue(pkt, PriorityDirect, delay, 0, true)
}

// SendZeroHopWithCodes sends pkt to neighbors only as TRANSPORT_DIRECT with
// the given transport codes, as firmware's sendZeroHop(packet, codes) does.
func (r *Router) SendZeroHopWithCodes(pkt *codec.Packet, codes [2]uint16) {
	pkt.Header = (pkt.Header &^ codec.PHRouteMask) | codec.RouteTypeTransportDirect
	pkt.TransportCodes = codes

	hashSize := r.settings().PathHashMode + 1
	pkt.PathLen = codec.PathInfo{HashSize: hashSize, HopCount: 0}.ToWireByte()
	pkt.PathHashSize = hashSize
	pkt.Path = nil

	r.dedup.MarkSeen(pkt)

	r.counters.SentDirect.Add(1)
	r.enqueue(pkt, PriorityDirect, 0, 0, true)
}

// broadcastToAllTransports sends a packet to every connected transport.
// Used for outbound packets originated by this node (no source to exclude).
func (r *Router) broadcastToAllTransports(pkt *codec.Packet) {
	r.mu.RLock()
	entries := make([]transportEntry, len(r.transports))
	copy(entries, r.transports)
	r.mu.RUnlock()

	for _, entry := range entries {
		if !entry.transport.IsConnected() {
			continue
		}
		if err := entry.transport.SendPacket(pkt); err != nil {
			r.log.Warn("failed to send packet",
				"transport", entry.source, "error", err)
		} else {
			r.counters.PacketsSent.Add(1)
		}
	}
}

// removeSelfFromPath removes the first hash entry from the packet's path,
// shifting all remaining bytes left. The hash size is determined from the
// packet's path encoding. This is called when this node is the next hop
// in a direct-routed packet.
func removeSelfFromPath(pkt *codec.Packet) {
	info := pkt.PathInfo()
	if info.HopCount == 0 {
		return
	}

	hashSize := int(info.HashSize)
	// Shift path left by hashSize bytes
	copy(pkt.Path, pkt.Path[hashSize:])
	pkt.Path = pkt.Path[:len(pkt.Path)-hashSize]

	// Decrement hop count, preserve hash mode
	newInfo := codec.PathInfo{HashSize: info.HashSize, HopCount: info.HopCount - 1}
	pkt.PathLen = newInfo.ToWireByte()
}
