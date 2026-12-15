package node

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/transport"
)

// Firmware's repeater still runs CLI sent as plain text by an admin, and ACKs
// it like a message.
func TestRepeaterCLI_LegacyPlainText(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	n.base.processPacket(buildRepeaterTxt(t, n, client, codec.TxtTypePlain, "get role"), transport.PacketSourceMQTT)

	reply, ok := lastCLIReply(t, n, client, ct)
	if !ok || reply != "> repeater" {
		t.Fatalf("reply = %q, %v", reply, ok)
	}
	id := clientID(client)
	want := crypto.ComputeAckHash(codec.BuildTxtMsgContent(200, codec.TxtTypePlain, 0, "get role", nil), id[:])
	var acked bool
	for _, p := range ct.sent {
		if p.PayloadType() == codec.PayloadTypeAck && binary.LittleEndian.Uint32(p.Payload) == want {
			acked = true
		}
	}
	if !acked {
		t.Error("legacy CLI text was not ACKed")
	}
}

func TestRepeaterCLI_Neighbors(t *testing.T) {
	n, _ := newTestRepeater(t, "adminpw", "guestpw")
	if got := n.cli.Execute("neighbors"); got != "-none-" {
		t.Errorf("no neighbors = %q", got)
	}
	now := n.base.Clock().GetCurrentTime()
	var a, b core.MeshCoreID
	copy(a[:], []byte{0xAB, 0xCD, 0x01, 0x02, 0xFF})
	copy(b[:], []byte{0x01, 0x02, 0x03, 0x04})
	n.neighbors.put(a, 0, now-30, -6)
	n.neighbors.put(b, 0, now-5, 40)
	if got := n.cli.Execute("neighbors"); got != "01020304:5:40\nABCD0102:30:-6" {
		t.Errorf("neighbors = %q", got)
	}
}

func TestRepeaterCLI_FirmwareReplies(t *testing.T) {
	n, _ := newTestRepeater(t, "adminpw", "guestpw")
	for _, tc := range []struct{ cmd, want string }{
		{"set repeat off", "OK - repeat is now OFF"},
		{"get repeat", "> off"},
		{"set repeat yes", "OK - repeat is now ON"},
		{"advert", "OK - Advert sent"},
		{"advert.zerohop", "OK - zerohop advert sent"},
		{"clear stats", "(OK - stats reset)"},
		{"clock sync", "unsupported"},
	} {
		if got := n.cli.Execute(tc.cmd); got != tc.want {
			t.Errorf("%q = %q, want %q", tc.cmd, got, tc.want)
		}
	}
	pk := n.base.PublicKey()
	if got := n.cli.Execute("get public.key"); got != "> "+strings.ToUpper(core.MeshCoreID(pk).String()) {
		t.Errorf("get public.key = %q, want uppercase hex", got)
	}
}

// Firmware only runs the stats commands and "get acl" from its serial console.
func TestRepeaterCLI_SerialOnly(t *testing.T) {
	n, _ := newTestRepeater(t, "adminpw", "guestpw")
	for _, cmd := range []string{"stats-packets", "stats-core", "stats-radio"} {
		if got := n.cli.ExecuteFrom(1000, cmd); got != "Unknown command" {
			t.Errorf("remote %s = %q", cmd, got)
		}
		if got := n.cli.Execute(cmd); got == "Unknown command" {
			t.Errorf("local %s refused", cmd)
		}
	}
	if got := n.cli.ExecuteFrom(1000, "get acl"); got != "??: acl" {
		t.Errorf("remote get acl = %q", got)
	}
}

func TestRepeaterCLI_ClockSync(t *testing.T) {
	var set uint32
	n, _ := newTestRepeater(t, "adminpw", "guestpw")
	n.cfg.OnSetClock = func(e uint32) error { set = e; return nil }
	ahead := n.base.Clock().GetCurrentTime() + 100
	if got := n.cli.ExecuteFrom(ahead, "clock sync"); !strings.HasPrefix(got, "OK - clock set: ") || set != ahead+1 {
		t.Errorf("clock sync = %q, set %d, want %d", got, set, ahead+1)
	}
	if got := n.cli.Execute("clock sync"); got != "ERR: clock cannot go backwards" {
		t.Errorf("local clock sync = %q", got)
	}
}

func TestRepeaterCLI_RemoteIsNotSerial(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)
	n.base.processPacket(buildRepeaterCLI(t, n, client, "stats-core"), transport.PacketSourceMQTT)
	if reply, _ := lastCLIReply(t, n, client, ct); reply != "Unknown command" {
		t.Errorf("remote stats-core = %q, want Unknown command", reply)
	}
}

func TestRepeaterCLI_ClearStats(t *testing.T) {
	n, _ := newTestRepeater(t, "adminpw", "guestpw")
	n.base.Router.Counters().RecvFlood.Add(3)
	n.cli.Execute("clear stats")
	if got := n.base.Router.Counters().Snapshot().RecvFlood; got != 0 {
		t.Errorf("RecvFlood = %d after clear stats", got)
	}
}
