package router

import (
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

// Firmware Dispatcher constants (v1.18.0).
const (
	// DutyCycleWindow is the period the airtime budget is measured over.
	DutyCycleWindow = time.Hour

	// CADRetryDelay is how long a send waits before checking a busy channel
	// again, and CADMaxBusy how long the channel may stay busy before the
	// send goes out anyway.
	CADRetryDelay = 200 * time.Millisecond
	CADMaxBusy    = 4 * time.Second

	minBudgetReserve = 100 * time.Millisecond
	maxTransUnit     = 255 // firmware MAX_TRANS_UNIT
)

// txGate holds queued sends back the way firmware's Dispatcher::checkSend
// does: while the airtime budget is low, and while the channel is busy. Only
// the drain goroutine touches it.
type txGate struct {
	factor    float64 // airtime factor the budget was last updated with; 0 when off
	budget    time.Duration
	updatedAt time.Time
	nextTx    time.Time
	busySince time.Time
}

func dutyCycle(factor float64) float64 { return 1 / (1 + factor) }

// refill tops the budget up for the time since the last update, at the duty
// cycle rate, capped at a full window's worth (Dispatcher::updateTxBudget).
func (g *txGate) refill(now time.Time, factor float64) {
	if factor != g.factor {
		if g.factor == 0 {
			g.budget = time.Duration(float64(DutyCycleWindow) * dutyCycle(factor))
			g.updatedAt = now
		}
		g.factor = factor
	}
	if factor == 0 {
		return
	}
	duty := dutyCycle(factor)
	refill := time.Duration(float64(now.Sub(g.updatedAt)) * duty)
	if refill <= 0 {
		return
	}
	g.budget = min(g.budget+refill, time.Duration(float64(DutyCycleWindow)*duty))
	g.updatedAt = now
}

// ready reports whether a send may go out now. maxAirtime is the airtime of
// a full-size packet; busy reports channel activity.
func (g *txGate) ready(now time.Time, factor float64, maxAirtime time.Duration, busy func() bool) (ok, cadTimeout bool) {
	g.refill(now, factor)
	if factor > 0 {
		if need := maxAirtime / 2; g.budget < need {
			g.nextTx = now.Add(time.Duration(float64(need-g.budget) / dutyCycle(factor)))
			return false, false
		}
	}
	if now.Before(g.nextTx) {
		return false, false
	}
	if busy() {
		if g.busySince.IsZero() {
			g.busySince = now
		}
		if now.Sub(g.busySince) <= CADMaxBusy {
			g.nextTx = now.Add(CADRetryDelay)
			return false, false
		}
		cadTimeout = true
	}
	g.busySince = time.Time{}
	return true, cadTimeout
}

// charge takes a sent packet's airtime out of the budget and, if that leaves
// it below the reserve, holds the next send until the reserve refills.
func (g *txGate) charge(now time.Time, factor float64, airtime time.Duration) {
	g.refill(now, factor)
	if factor == 0 {
		return
	}
	g.budget = max(g.budget-airtime, 0)
	if g.budget < minBudgetReserve {
		g.nextTx = now.Add(time.Duration(float64(minBudgetReserve-g.budget) / dutyCycle(factor)))
	} else {
		g.nextTx = now
	}
}

// channelBusy reports whether any connected transport that can sense its
// channel hears activity.
func (r *Router) channelBusy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.transports {
		if s, ok := e.transport.(transport.ChannelSensor); ok && e.transport.IsConnected() && s.ChannelBusy() {
			return true
		}
	}
	return false
}

// SetAirtimeFactor sets firmware's airtime factor (af, 0-9): the node keeps its
// transmit time near 1/(1+af) of each DutyCycleWindow, deferring queued sends
// when the budget runs low. Firmware's default is 1, a 50% duty cycle.
//
// Zero turns the budget off. On a radio, firmware's af 0 (100%) never defers
// anything, since a radio can't transmit for longer than real time; a transport
// can, so here it means no limit at all. The budget only applies once Start
// has been called and is charged with each packet's estimated airtime.
func (r *Router) SetAirtimeFactor(af float64) {
	r.updateSettings(func(s *settings) { s.AirtimeFactor = max(af, 0) })
}

// GetAirtimeFactor returns the airtime factor set by SetAirtimeFactor.
func (r *Router) GetAirtimeFactor() float64 { return r.settings().AirtimeFactor }

// packetAirtime estimates the on-air time of pkt as sent.
func packetAirtime(radio RadioParams, pkt *codec.Packet) time.Duration {
	return radio.Airtime(len(pkt.WriteTo()))
}
