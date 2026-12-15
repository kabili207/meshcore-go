package node

import (
	"bytes"
	"errors"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/event"
)

// Firmware CMD_SEND_PATH_DISCOVERY_REQ floods a base telemetry request, and
// MyMesh::onContactPathRecv reports the PATH that answers it with both routes,
// without storing the route, treating it as a response or sending a
// reciprocal PATH.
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
		case *event.TelemetryResponse, *event.UnhandledResponse, *event.ResponseReceived, *event.ContactPathUpdated:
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
	// The base class never sees the PATH, so the stored route is unchanged.
	if ct := alice.base.Contacts().GetByPubKey(bob.ID()); ct.HasDirectPath() {
		t.Errorf("discovery stored path len %#x, want it left unknown", ct.OutPathLen)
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

func TestSendRawData(t *testing.T) {
	n, cap := newTestCompanion(t)
	if err := n.base.SendRawData(0, nil, []byte{1, 2, 3}); !errors.Is(err, ErrBadRawData) {
		t.Errorf("3 bytes: %v, want ErrBadRawData", err)
	}
	if err := n.base.SendRawData(0x41, []byte{0xA1, 0xA2}, []byte{1, 2, 3, 4}); err != nil {
		t.Fatal(err)
	}
	p := cap.snapshot()[0]
	if p.PayloadType() != codec.PayloadTypeRawCustom || p.IsFlood() || p.PathLen != 0x41 || !bytes.Equal(p.Path, []byte{0xA1, 0xA2}) {
		t.Errorf("sent type=%d flood=%v path=%x/%x", p.PayloadType(), p.IsFlood(), p.PathLen, p.Path)
	}
}

// Router.SendRaw leaves a prebuilt packet's route and path alone.
func TestRouterSendRaw(t *testing.T) {
	n, cap := newTestCompanion(t)
	pkt := codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeFlood, []byte{1, 2, 3, 4})
	pkt.PathLen, pkt.Path = 2, []byte{0x11, 0x22}
	n.base.Router.SendRaw(pkt, 1)
	p := cap.snapshot()[0]
	if !p.IsFlood() || p.PathLen != 2 || !bytes.Equal(p.Path, []byte{0x11, 0x22}) {
		t.Errorf("sent flood=%v path=%x/%x, want it unchanged", p.IsFlood(), p.PathLen, p.Path)
	}
}
