package router

import (
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
)

// Firmware's sendFlood queues PATH at 2, ADVERT at 3 and the rest at 1;
// sendDirect queues PATH at 1 and the rest at 0.
func TestSendPriorities(t *testing.T) {
	r := New(Config{SelfID: selfID(0xAA)})
	r.started = true // queue without draining
	pkt := func(pt uint8) *codec.Packet {
		return &codec.Packet{Header: pt << codec.PHTypeShift, Payload: []byte{1, 2, 3, 4}}
	}
	sends := []struct {
		name string
		send func()
		want uint8
	}{
		{"flood advert", func() { r.SendFlood(pkt(codec.PayloadTypeAdvert)) }, 3},
		{"flood path", func() { r.SendFlood(pkt(codec.PayloadTypePath)) }, 2},
		{"flood text", func() { r.SendFlood(pkt(codec.PayloadTypeTxtMsg)) }, 1},
		{"scoped advert", func() { r.SendFloodScoped(pkt(codec.PayloadTypeAdvert)) }, 3},
		{"keyed path", func() { r.SendFloodWithKey(pkt(codec.PayloadTypePath), [16]byte{1}) }, 2},
		{"relay advert", func() { r.SendFloodAsRelay(pkt(codec.PayloadTypeAdvert)) }, 3},
		{"direct path", func() { r.SendDirect(pkt(codec.PayloadTypePath), []byte{0x11}) }, 1},
		{"direct text", func() { r.SendDirect(pkt(codec.PayloadTypeTxtMsg), []byte{0x11}) }, 0},
		{"direct path via stored path", func() { r.SendDirectPath(pkt(codec.PayloadTypePath), 1, []byte{0x11}, 0) }, 1},
	}
	for _, tc := range sends {
		tc.send()
		r.queue.mu.Lock()
		got := r.queue.items[len(r.queue.items)-1].priority
		r.queue.mu.Unlock()
		if got != tc.want {
			t.Errorf("%s: priority %d, want %d", tc.name, got, tc.want)
		}
	}
}
