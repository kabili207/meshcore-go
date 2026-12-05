package node

import (
	"bytes"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

// Firmware shareContactZeroHop sends the saved advert as TRANSPORT_DIRECT
// with codes {0, 0} and no path.
func TestShareAdvert(t *testing.T) {
	node, _ := testNode(t)
	ct := &captureTransport{}
	node.Router.AddTransport(ct, transport.PacketSourceMQTT)

	saved := (&codec.Packet{
		Header:       codec.PayloadTypeAdvert<<codec.PHTypeShift | codec.RouteTypeFlood,
		PathLen:      codec.PathInfo{HashSize: 1, HopCount: 2}.ToWireByte(),
		PathHashSize: 1,
		Path:         []byte{0xA1, 0xB2},
		Payload:      []byte{1, 2, 3, 4},
	}).WriteTo()
	if err := node.ShareAdvert(saved); err != nil {
		t.Fatal(err)
	}
	pkt := lastOfType(t, ct.snapshot(), codec.PayloadTypeAdvert)
	if pkt.RouteType() != codec.RouteTypeTransportDirect || pkt.TransportCodes != [2]uint16{} ||
		pkt.HopCount() != 0 || len(pkt.Path) != 0 || !bytes.Equal(pkt.Payload, []byte{1, 2, 3, 4}) {
		t.Errorf("shared %+v, want zero-hop TRANSPORT_DIRECT with codes 0,0", pkt)
	}

	notAdvert := codec.NewPacket(codec.PayloadTypeTxtMsg, codec.RouteTypeFlood, []byte{1}).WriteTo()
	if err := node.ShareAdvert(notAdvert); err != ErrNotAdvert {
		t.Errorf("text packet: err %v, want ErrNotAdvert", err)
	}
}
