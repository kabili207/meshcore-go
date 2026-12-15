package router

import (
	"bytes"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

func gateRouter(self byte, forward bool) (*Router, *mockTransport, *int) {
	mt := newMockTransport()
	r := New(Config{SelfID: selfID(self), ForwardPackets: forward})
	r.AddTransport(mt, transport.PacketSourceMQTT)
	var dispatched int
	r.SetPacketHandler(func(*codec.Packet, transport.PacketSource) { dispatched++ })
	return r, mt, &dispatched
}

// S sends to D through R1 while D can hear S. D must not mark S's copy seen,
// or R1's relay (same payload, so the same hash) is dropped as a duplicate.
func TestHandlePacket_OverheardDirectStillDelivered(t *testing.T) {
	r, _, dispatched := gateRouter(0xDD, false)
	payload := []byte{0xDD, 0x55, 0x01, 0x02, 0x03, 0x04}

	r.HandlePacket(makeDirectPacket(codec.PayloadTypeTxtMsg, []byte{0xAA}, payload), transport.PacketSourceSerial)
	r.HandlePacket(makeDirectPacket(codec.PayloadTypeTxtMsg, nil, payload), transport.PacketSourceSerial)

	if *dispatched != 1 {
		t.Errorf("dispatched %d times, want 1 (the relayed copy)", *dispatched)
	}
}

// The same holds for a relay that hears the hop before its own.
func TestHandlePacket_OverheardDirectStillRelayed(t *testing.T) {
	r, mt, _ := gateRouter(0xBB, true)
	payload := []byte{0xDD, 0x55, 0x01, 0x02, 0x03, 0x04}

	r.HandlePacket(makeDirectPacket(codec.PayloadTypeTxtMsg, []byte{0xAA, 0xBB}, payload), transport.PacketSourceSerial)
	r.HandlePacket(makeDirectPacket(codec.PayloadTypeTxtMsg, []byte{0xBB}, payload), transport.PacketSourceSerial)

	if mt.sentCount() != 1 {
		t.Errorf("sent %d, want 1", mt.sentCount())
	}
}

// Firmware neither delivers nor relays these zero-hop or flood packets.
func TestHandlePacket_DropsWhatFirmwareDrops(t *testing.T) {
	short := func(pt uint8, n int) *codec.Packet {
		pkt := makeFloodPacket(pt, nil)
		pkt.Payload = make([]byte, n)
		return pkt
	}
	cases := map[string]*codec.Packet{
		"flood raw custom":         makeFloodPacket(codec.PayloadTypeRawCustom, []byte{0x01, 0x02, 0x03}),
		"flood discovery control":  makeFloodPacket(codec.PayloadTypeControl, []byte{0x80, 0x01}),
		"flood other control":      makeFloodPacket(codec.PayloadTypeControl, []byte{0x10, 0x01}),
		"zero-hop other control":   makeDirectPacket(codec.PayloadTypeControl, nil, []byte{0x10, 0x01}),
		"discovery control w/ hop": makeDirectPacket(codec.PayloadTypeControl, []byte{0xAA}, []byte{0x80, 0x01}),
		"flood trace":              makeFloodPacket(codec.PayloadTypeTrace, codec.BuildTracePayload(1, 2, 0, []byte{0xAA})),
		"unknown type":             makeFloodPacket(0x0C, []byte{0x01, 0x02, 0x03, 0x04, 0x05}),
		"short ack":                short(codec.PayloadTypeAck, 3),
		"short txt":                short(codec.PayloadTypeTxtMsg, 4),
		"short anon req":           short(codec.PayloadTypeAnonReq, 35),
		"short grp txt":            short(codec.PayloadTypeGrpTxt, 3),
		"short advert":             short(codec.PayloadTypeAdvert, codec.AdvertMinSize-1),
	}
	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			r, mt, dispatched := gateRouter(0xAA, true)
			r.HandlePacket(pkt, transport.PacketSourceSerial)
			if *dispatched != 0 || mt.sentCount() != 0 {
				t.Errorf("dispatched %d, sent %d; want neither", *dispatched, mt.sentCount())
			}
		})
	}
}

// These are delivered but never relayed.
func TestHandlePacket_DeliveredNotRelayed(t *testing.T) {
	cases := map[string]*codec.Packet{
		"zero-hop raw custom":        makeDirectPacket(codec.PayloadTypeRawCustom, nil, []byte{0x01}),
		"zero-hop discovery control": makeDirectPacket(codec.PayloadTypeControl, nil, []byte{0x80, 0x01}),
		"flood multipart ack": makeFloodPacket(codec.PayloadTypeMultipart,
			codec.BuildMultipartPayload(0, codec.PayloadTypeAck, codec.BuildAckPayload(0x01020304))),
	}
	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			r, mt, dispatched := gateRouter(0xAA, true)
			r.HandlePacket(pkt, transport.PacketSourceSerial)
			if *dispatched != 1 || mt.sentCount() != 0 {
				t.Errorf("dispatched %d, sent %d; want 1 and 0", *dispatched, mt.sentCount())
			}
		})
	}
}

// Firmware relays a flood only if its hash still fits in the 64-byte path. The
// hop count must also fit its 6 bits, or the path length byte wraps.
func TestHandlePacket_FloodPathOverflow(t *testing.T) {
	for _, tc := range []struct {
		hashSize, hops uint8
		relayed        bool
	}{
		{2, 31, true},  // 32 hashes, 64 bytes
		{2, 32, false}, // 66 bytes
		{3, 20, true},  // 63 bytes
		{3, 21, false}, // 66 bytes
		{1, 62, true},
		{1, 63, false}, // a 64th hop doesn't fit in 6 bits
	} {
		r, mt, _ := gateRouter(0xAA, true)
		r.SetMaxFloodHops(64)
		pkt := makeFloodPacket(codec.PayloadTypeTxtMsg, []byte{tc.hashSize, tc.hops})
		pkt.PathLen = codec.PathInfo{HashSize: tc.hashSize, HopCount: tc.hops}.ToWireByte()
		pkt.Path = bytes.Repeat([]byte{0x01}, int(tc.hashSize)*int(tc.hops))
		r.HandlePacket(pkt, transport.PacketSourceSerial)
		if got := mt.sentCount() == 1; got != tc.relayed {
			t.Errorf("hash size %d, %d hops: relayed = %v, want %v", tc.hashSize, tc.hops, got, tc.relayed)
		}
	}
}
