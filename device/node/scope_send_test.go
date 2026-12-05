package node

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/transport"
)

// lastOfType returns the last captured packet of payloadType.
func lastOfType(t *testing.T, pkts []*codec.Packet, payloadType uint8) *codec.Packet {
	t.Helper()
	for i := len(pkts) - 1; i >= 0; i-- {
		if pkts[i].PayloadType() == payloadType {
			return pkts[i]
		}
	}
	t.Fatalf("no packet of type %d sent", payloadType)
	return nil
}

// assertScope checks a flood carries scope's transport code, or none for a
// zero scope.
func assertScope(t *testing.T, pkt *codec.Packet, scope router.TransportKey) {
	t.Helper()
	if scope.IsNull() {
		if pkt.RouteType() != codec.RouteTypeFlood {
			t.Errorf("route type = %d, want un-scoped RouteTypeFlood", pkt.RouteType())
		}
		return
	}
	if pkt.RouteType() != codec.RouteTypeTransportFlood {
		t.Fatalf("route type = %d, want RouteTypeTransportFlood", pkt.RouteType())
	}
	if got, want := pkt.TransportCodes[0], scope.CalcTransportCode(pkt); got != want {
		t.Errorf("transport_codes[0] = %d, want %d", got, want)
	}
}

func TestSendGroupText_Scope(t *testing.T) {
	routerScope := router.TransportKeyFromRegion("#us")
	eu := router.TransportKeyFromRegion("#eu")
	zero := router.TransportKey{}

	tests := []struct {
		name string
		opts GroupSendOptions
		want router.TransportKey
	}{
		{"nil uses router scope", GroupSendOptions{}, routerScope},
		{"per-send key", GroupSendOptions{Scope: &eu}, eu},
		{"zero key is un-scoped", GroupSendOptions{Scope: &zero}, zero},
		{"relay with per-send key", GroupSendOptions{Scope: &eu, AsRelay: true}, eu},
		{"relay with zero key", GroupSendOptions{Scope: &zero, AsRelay: true}, zero},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			node, _ := testNode(t)
			ct := &captureTransport{}
			node.Router.AddTransport(ct, transport.PacketSourceMQTT)
			node.Router.SetSendScope(routerScope)

			if err := node.SendGroupText(crypto.DefaultChannelKey, "hi", tc.opts); err != nil {
				t.Fatal(err)
			}
			sent := lastOfType(t, ct.snapshot(), codec.PayloadTypeGrpTxt)
			assertScope(t, sent, tc.want)
			if wantHops := map[bool]int{false: 0, true: 1}[tc.opts.AsRelay]; sent.HopCount() != wantHops {
				t.Errorf("hop count = %d, want %d", sent.HopCount(), wantHops)
			}
			if got := node.Router.SendScope(); got != routerScope {
				t.Error("a per-send scope changed the router's send scope")
			}
		})
	}
}

func TestSendGroupText_Timestamp(t *testing.T) {
	node, _ := testNode(t)
	ct := &captureTransport{}
	node.Router.AddTransport(ct, transport.PacketSourceMQTT)

	key := crypto.DefaultChannelKey
	if err := node.SendGroupText(key, "hi", GroupSendOptions{Timestamp: 1234567}); err != nil {
		t.Fatal(err)
	}
	grp, err := codec.ParseGroupPayload(lastOfType(t, ct.snapshot(), codec.PayloadTypeGrpTxt).Payload)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.DecryptGroupMessage(codec.PrependMAC(grp.MAC, grp.Ciphertext), key)
	if err != nil {
		t.Fatal(err)
	}
	ts, _, msg, err := crypto.ParseGrpTxtPlaintext(pt)
	if err != nil {
		t.Fatal(err)
	}
	if ts != 1234567 || msg != "hi" {
		t.Errorf("got ts %d msg %q, want 1234567 %q", ts, msg, "hi")
	}
}

func TestSendGroupData_Scope(t *testing.T) {
	node, _ := testNode(t)
	ct := &captureTransport{}
	node.Router.AddTransport(ct, transport.PacketSourceMQTT)
	node.Router.SetSendScope(router.TransportKeyFromRegion("#us"))

	eu := router.TransportKeyFromRegion("#eu")
	if err := node.SendGroupData(crypto.DefaultChannelKey, 0x1234, []byte{1, 2, 3}, GroupSendOptions{Scope: &eu}); err != nil {
		t.Fatal(err)
	}
	assertScope(t, lastOfType(t, ct.snapshot(), codec.PayloadTypeGrpData), eu)
}

func TestSendGroupData_Direct(t *testing.T) {
	node, _ := testNode(t)
	ct := &captureTransport{}
	node.Router.AddTransport(ct, transport.PacketSourceMQTT)

	opts := GroupSendOptions{Direct: true, PathLen: 0x42, Path: []byte{0xA1, 0xA2, 0xB1, 0xB2}}
	if err := node.SendGroupData(crypto.DefaultChannelKey, 0x1234, []byte{1, 2, 3}, opts); err != nil {
		t.Fatal(err)
	}
	pkt := lastOfType(t, ct.snapshot(), codec.PayloadTypeGrpData)
	if pkt.RouteType() != codec.RouteTypeDirect || pkt.PathLen != 0x42 || len(pkt.Path) != 4 {
		t.Errorf("route %d path_len %#x path %x, want direct 0x42 a1a2b1b2", pkt.RouteType(), pkt.PathLen, pkt.Path)
	}
}

func TestSendText_WithScope(t *testing.T) {
	routerScope := router.TransportKeyFromRegion("#us")
	eu := router.TransportKeyFromRegion("#eu")

	tests := []struct {
		name string
		opts []SendOption
		want router.TransportKey
	}{
		{"default uses router scope", nil, routerScope},
		{"per-send key", []SendOption{WithScope(eu)}, eu},
		{"zero key is un-scoped", []SendOption{WithScope(router.TransportKey{})}, router.TransportKey{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			comp, ct := newTestCompanion(t)
			comp.base.Router.SetSendScope(routerScope)
			peer, _ := crypto.GenerateKeyPair()
			peerID := clientID(peer)
			if _, err := comp.base.Contacts().AddContact(&contact.ContactInfo{
				ID: peerID, Type: codec.NodeTypeChat, OutPathLen: contact.PathUnknown,
			}); err != nil {
				t.Fatal(err)
			}

			if err := comp.SendText(context.Background(), peerID, "hi", tc.opts...); err != nil {
				t.Fatal(err)
			}
			assertScope(t, lastOfType(t, ct.sent, codec.PayloadTypeTxtMsg), tc.want)
		})
	}
}

func sentGroupText(t *testing.T, ct *captureTransport, key []byte) (uint32, string) {
	t.Helper()
	grp, err := codec.ParseGroupPayload(lastOfType(t, ct.snapshot(), codec.PayloadTypeGrpTxt).Payload)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.DecryptGroupMessage(codec.PrependMAC(grp.MAC, grp.Ciphertext), key)
	if err != nil {
		t.Fatal(err)
	}
	ts, _, msg, err := crypto.ParseGrpTxtPlaintext(pt)
	if err != nil {
		t.Fatal(err)
	}
	return ts, msg
}

// Firmware's sendGroupMessage sends "<name>: <text>", cut to MAX_TEXT_LEN.
func TestSendChannelMessage(t *testing.T) {
	key := crypto.DefaultChannelKey
	long := strings.Repeat("a", 150) + strings.Repeat("é", 10) // é is 2 bytes

	tests := []struct {
		name, sender, text, want string
	}{
		{"prefixed", "kabi", "hello", "kabi: hello"},
		{"cut to fit", "kabi", strings.Repeat("x", 200), "kabi: " + strings.Repeat("x", codec.MaxTextLen-6)},
		// 5 bytes of prefix leave 155, which ends inside the third é, so the
		// cut backs up to 154.
		{"cut at a character", "kab", long, "kab: " + strings.Repeat("a", 150) + "éé"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			comp, ct := newTestCompanion(t)
			if err := comp.SendChannelMessage(key, tc.sender, tc.text, GroupSendOptions{Timestamp: 42}); err != nil {
				t.Fatal(err)
			}
			ts, msg := sentGroupText(t, ct, key)
			if msg != tc.want {
				t.Errorf("sent %q, want %q", msg, tc.want)
			}
			if len(msg) > codec.MaxTextLen || !utf8.ValidString(msg) {
				t.Errorf("sent %d bytes, valid UTF-8 %v", len(msg), utf8.ValidString(msg))
			}
			if ts != 42 {
				t.Errorf("timestamp = %d, want 42", ts)
			}
		})
	}
}
