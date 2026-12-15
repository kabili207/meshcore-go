package router

import "github.com/kabili207/meshcore-go/core/codec"

// ReplyScope selects the transport scope a flooded reply is sent with.
// Ported from the firmware's RoutingPolicy.h (v1.17).
type ReplyScope uint8

const (
	// ReplyScopeRequest reuses the scope the request arrived on.
	ReplyScopeRequest ReplyScope = iota
	// ReplyScopeDefault falls back to this node's default region scope.
	ReplyScopeDefault
	// ReplyScopeNone sends un-scoped (RouteTypeFlood).
	ReplyScopeNone
)

func (s ReplyScope) String() string {
	switch s {
	case ReplyScopeRequest:
		return "request"
	case ReplyScopeDefault:
		return "default"
	case ReplyScopeNone:
		return "none"
	}
	return "unknown"
}

// ChooseReplyScope decides how to scope a flooded reply.
//
// The case that motivated this upstream: a reply sent un-scoped is dropped at
// hop 0 by any repeater running flood.max.unscoped=0. So when the request's
// scope cannot be resolved, falling back to a configured default beats sending
// un-scoped. The exception is a requester that deliberately flooded un-scoped,
// which is mirrored rather than overridden.
//
// Mirrors firmware's chooseReplyScope.
func ChooseReplyScope(requestScopeKnown, requestWasUnscopedFlood, defaultScopeKnown bool) ReplyScope {
	if requestScopeKnown {
		return ReplyScopeRequest
	}
	if requestWasUnscopedFlood {
		return ReplyScopeNone // requester chose un-scoped, so mirror it
	}
	if defaultScopeKnown {
		// Scope unknowable: the request came in DIRECT (no transport codes), or
		// its code matched no configured region.
		return ReplyScopeDefault
	}
	return ReplyScopeNone
}

// ResolveReplyScope picks the transport key for a flooded reply to origPkt,
// applying ChooseReplyScope against this router's region map and configured
// scopes. A null return means send un-scoped.
//
// origPkt may be nil (no originating packet, e.g. an unsolicited send), which
// is treated as "scope unknowable" and so uses the default scope when set.
func (r *Router) ResolveReplyScope(origPkt *codec.Packet) TransportKey {
	var requestScope TransportKey
	requestScopeKnown := false
	requestWasUnscopedFlood := false

	if origPkt != nil {
		switch {
		case origPkt.IsFlood() && isUnscoped(origPkt):
			// Firmware only counts it as the wildcard region when the wildcard
			// allows flood. Otherwise the scope is unknown and the default applies.
			rm := r.settings().RegionMap
			requestWasUnscopedFlood = rm == nil || rm.Wildcard().Flags&RegionDenyFlood == 0
		case origPkt.RouteType() == codec.RouteTypeTransportFlood:
			// Resolve the code back to a region we hold a key for. The code is
			// an HMAC over the request's own payload, so this must be done
			// against the original packet. A code matching no region leaves the
			// scope unknown, as firmware leaves recv_pkt_region NULL.
			if key, ok := r.matchScopeKey(origPkt); ok {
				requestScope = key
				requestScopeKnown = true
			}
		}
	}

	defaultScope := r.DefaultRegionScope()
	if defaultScope.IsNull() {
		defaultScope = r.cfg.DefaultReplyScope
	}
	if defaultScope.IsNull() {
		// Fall back to the send scope, so a node configured with only SendScope
		// keeps its previous behavior.
		defaultScope = r.SendScope()
	}

	switch ChooseReplyScope(requestScopeKnown, requestWasUnscopedFlood, !defaultScope.IsNull()) {
	case ReplyScopeRequest:
		return requestScope
	case ReplyScopeDefault:
		return defaultScope
	default:
		return TransportKey{}
	}
}

// RequestRegion returns the region a scoped flood arrived in, as firmware's
// recv_pkt_region, or nil when it was un-scoped, direct, matched no region that
// allows flood, or matched only the wildcard.
func (r *Router) RequestRegion(pkt *codec.Packet) *RegionEntry {
	rm := r.settings().RegionMap
	if rm == nil || pkt.RouteType() != codec.RouteTypeTransportFlood {
		return nil
	}
	region := rm.FindMatch(pkt, RegionDenyFlood)
	if region == nil || region.ID == 0 {
		return nil
	}
	return region
}

// matchScopeKey returns the transport key of the first region whose code
// matches the packet's transport_codes[0]. Unlike FindMatch, which answers
// "may this be forwarded", this answers "which key was it sent with", so it
// applies no flag mask: a region that denies forwarding is still the region the
// request arrived on, and a reply to it belongs in the same scope.
func (r *Router) matchScopeKey(pkt *codec.Packet) (TransportKey, bool) {
	rm := r.settings().RegionMap
	if rm == nil {
		return TransportKey{}, false
	}

	for i := range rm.Count() {
		keys := rm.TransportKeysFor(rm.ByIndex(i))
		for j := range keys {
			if keys[j].CalcTransportCode(pkt) == pkt.TransportCodes[0] {
				return keys[j], true
			}
		}
	}
	return TransportKey{}, false
}

// DefaultRegionScope returns the first key of the region map's default region
// ("region default"), or a null key when there is none. Firmware's
// default_scope: the reply fallback, and the scope of the node's own floods
// when no SendScope override is set. It is cached, as firmware caches
// default_scope, so it is safe to call from any goroutine. See
// RefreshDefaultScope.
func (r *Router) DefaultRegionScope() TransportKey {
	return r.settings().DefaultScope
}

// RefreshDefaultScope recomputes the cached DefaultRegionScope from the region
// map. Call it after changing the map directly; SetRegionMap and the region
// CLI of the repeater and room server already do.
func (r *Router) RefreshDefaultScope() {
	r.updateSettings(func(s *settings) { s.DefaultScope = defaultScopeOf(s.RegionMap) })
}

// defaultScopeOf returns the first key of rm's default region, or a null key.
func defaultScopeOf(rm *RegionMap) TransportKey {
	if rm == nil {
		return TransportKey{}
	}
	def := rm.DefaultRegion()
	if def == nil {
		return TransportKey{}
	}
	if keys := rm.TransportKeysFor(def); len(keys) > 0 {
		return keys[0]
	}
	return TransportKey{}
}
