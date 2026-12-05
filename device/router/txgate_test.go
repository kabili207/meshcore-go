package router

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

func notBusy() bool { return false }

// Firmware Dispatcher: the budget starts at a full window's share, each send
// takes its airtime out, and sends stop once less than half a full packet's
// airtime is left, until the duty cycle refills it.
func TestTxGate_Budget(t *testing.T) {
	var g txGate
	now := time.Unix(1000, 0)
	const af = 1.0 // 50%: 30 minutes of airtime per hour
	maxAir := time.Second

	if ok, _ := g.ready(now, af, maxAir, notBusy); !ok {
		t.Fatal("fresh budget held a send")
	}
	if g.budget != 30*time.Minute {
		t.Fatalf("starting budget %v, want 30m", g.budget)
	}

	g.charge(now, af, 30*time.Minute-400*time.Millisecond)
	if ok, _ := g.ready(now, af, maxAir, notBusy); ok {
		t.Fatal("sent with 400ms left, under half a full packet")
	}
	// 100ms short at 50% duty takes 200ms to refill.
	if want := now.Add(200 * time.Millisecond); !g.nextTx.Equal(want) {
		t.Errorf("next send at %v, want %v", g.nextTx, want)
	}
	if ok, _ := g.ready(now.Add(200*time.Millisecond), af, maxAir, notBusy); !ok {
		t.Error("still held after the budget refilled")
	}
}

func TestTxGate_ReserveHoldsNextSend(t *testing.T) {
	var g txGate
	now := time.Unix(1000, 0)
	g.ready(now, 1, 0, notBusy)
	g.charge(now, 1, 30*time.Minute-40*time.Millisecond)
	// 60ms under the 100ms reserve at 50% duty: 120ms.
	if ok, _ := g.ready(now.Add(119*time.Millisecond), 1, 0, notBusy); ok {
		t.Error("sent before the reserve refilled")
	}
	if ok, _ := g.ready(now.Add(120*time.Millisecond), 1, 0, notBusy); !ok {
		t.Error("held after the reserve refilled")
	}
}

func TestTxGate_OffNeverHolds(t *testing.T) {
	var g txGate
	now := time.Unix(1000, 0)
	for range 100 {
		if ok, _ := g.ready(now, 0, time.Second, notBusy); !ok {
			t.Fatal("held a send with the budget off")
		}
		g.charge(now, 0, time.Hour)
	}
}

// Firmware checkSend: a busy channel defers the send in 200ms steps, and after
// 4s of continuous activity the send goes out anyway.
func TestTxGate_CAD(t *testing.T) {
	var g txGate
	start := time.Unix(1000, 0)
	busy := func() bool { return true }

	if ok, _ := g.ready(start, 0, 0, busy); ok {
		t.Fatal("sent on a busy channel")
	}
	if ok, _ := g.ready(start.Add(100*time.Millisecond), 0, 0, busy); ok {
		t.Fatal("rechecked before the retry delay")
	}
	if ok, _ := g.ready(start.Add(CADMaxBusy), 0, 0, busy); ok {
		t.Fatal("gave up waiting before the channel was busy for longer than CADMaxBusy")
	}
	ok, timeout := g.ready(start.Add(CADMaxBusy+CADRetryDelay), 0, 0, busy)
	if !ok || !timeout {
		t.Fatalf("ok=%v timeout=%v after %v busy, want a forced send", ok, timeout, CADMaxBusy+CADRetryDelay)
	}
	if !g.busySince.IsZero() {
		t.Error("busy start not reset after sending")
	}
}

type sensingTransport struct {
	*mockTransport
	busy atomic.Bool
}

func (s *sensingTransport) ChannelBusy() bool { return s.busy.Load() }

func TestRouter_HoldsSendsWhileChannelBusy(t *testing.T) {
	st := &sensingTransport{mockTransport: newMockTransport()}
	st.busy.Store(true)
	r := New(Config{SelfID: selfID(0xAA), DrainInterval: time.Millisecond})
	r.AddTransport(st, transport.PacketSourceSerial)
	r.Start(context.Background())
	defer r.Stop()

	r.SendZeroHop(codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeDirect, []byte{1, 2, 3, 4}))
	time.Sleep(50 * time.Millisecond)
	if n := st.sentCount(); n != 0 {
		t.Fatalf("sent %d packets on a busy channel", n)
	}
	st.busy.Store(false)
	deadline := time.Now().Add(time.Second)
	for st.sentCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st.sentCount() != 1 {
		t.Error("packet not sent once the channel cleared")
	}
}
