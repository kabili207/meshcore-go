package node

import (
	"errors"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/event"
)

// Firmware CMD_SEND_PATH_DISCOVERY_REQ floods a base telemetry request, and
// MyMesh::onContactPathRecv reports the PATH that answers it with both routes,
// without treating it as a response or sending a reciprocal PATH.
func TestPathDiscoveryResponse(t *testing.T) {
	alice, aliceCap := newTestCompanion(t)
	bob, bobCap := newTestCompanion(t)
	befriend(t, alice, bob)
	bob.SetTelemetryPolicy(&TelemetryPolicy{Base: TelemetryAllowAll, BatteryMilliVolts: 4000})

	var got *event.PathDiscoveryResponse
	var stray []any
	alice.OnEvent(func(evt any) {
		switch e := evt.(type) {
		case *event.PathDiscoveryResponse:
			got = e
		case *event.TelemetryResponse, *event.UnhandledResponse, *event.ResponseReceived:
			stray = append(stray, e)
		}
	})

	tag, est, err := alice.SendPathDiscoveryReq(bob.ID())
	if err != nil {
		t.Fatal(err)
	}
	if est <= 0 {
		t.Errorf("estimated timeout = %v", est)
	}
	if p := aliceCap.snapshot()[0]; !p.IsFlood() {
		t.Error("discovery request was not flooded")
	}
	deliver(aliceCap, bob, 0)
	sentBefore := len(aliceCap.snapshot())
	deliver(bobCap, alice, 0)

	if got == nil {
		t.Fatal("no PathDiscoveryResponse")
	}
	if got.Tag != tag || got.From != bob.ID() {
		t.Errorf("response tag=%d from=%x, want tag=%d from bob", got.Tag, got.From[:4], tag)
	}
	if len(stray) != 0 {
		t.Errorf("discovery answer also surfaced as %T", stray[0])
	}
	if n := len(aliceCap.snapshot()); n != sentBefore {
		t.Errorf("alice sent %d packets after the answer, want no reciprocal PATH", n-sentBefore)
	}
}

func TestSendControlData(t *testing.T) {
	n, cap := newTestCompanion(t)
	tooLong := make([]byte, codec.MaxPacketPayload+1)
	tooLong[0] = 0x80
	for _, bad := range [][]byte{nil, {0x01, 2}, tooLong} {
		if err := n.base.SendControlData(bad); !errors.Is(err, ErrBadControlData) {
			t.Errorf("SendControlData(%d bytes) = %v, want ErrBadControlData", len(bad), err)
		}
	}
	if err := n.base.SendControlData([]byte{0x81, 7}); err != nil {
		t.Fatal(err)
	}
	p := cap.snapshot()[0]
	if p.PayloadType() != codec.PayloadTypeControl || p.IsFlood() || p.HopCount() != 0 {
		t.Errorf("sent type=%d flood=%v hops=%d, want zero-hop CONTROL", p.PayloadType(), p.IsFlood(), p.HopCount())
	}
}
