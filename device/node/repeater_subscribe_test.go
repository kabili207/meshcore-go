package node

import (
	"encoding/binary"
	"testing"

	cayennelpp "github.com/TheThingsNetwork/go-cayenne-lib"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
	"github.com/kabili207/meshcore-go/transport"
)

// tempSensor reports a settable temperature on the self channel.
type tempSensor struct{ temp float64 }

func (s *tempSensor) QuerySensors(_ uint8, enc cayennelpp.Encoder) {
	enc.AddTemperature(telemetry.ChannelSelf, s.temp)
}

// newSubRepeater returns a repeater with a temperature sensor, a region map
// whose default region is #home, and a read-only client logged in.
func newSubRepeater(t *testing.T) (*RepeaterNode, *captureTransport, *crypto.KeyPair, *tempSensor) {
	t.Helper()
	n, ct := newROTestRepeater(t, 0)
	sensor := &tempSensor{temp: 20}
	n.cfg.Telemetry = sensor
	rm := router.NewRegionMap(nil)
	n.base.Router.SetRegionMap(rm)
	if got := n.ExecuteCLI("region default home"); got != " default scope is now home" {
		t.Fatalf("region default: %q", got)
	}
	client, _ := crypto.GenerateKeyPair()
	if perms := loginPerms(t, n, ct, client, 100, "ropw"); perms != int(codec.PermACLReadOnly) {
		t.Fatalf("login perms = %d, want read-only", perms)
	}
	return n, ct, client, sensor
}

// tempDelta watches the self temperature with a 1.0 C minimum delta.
var tempDelta = []byte{telemetry.ChannelSelf, 103, 0x00, 0x0A}

func subscribeData(pushTag uint32, timeout uint16, deltas []byte) []byte {
	d := make([]byte, 8, 8+len(deltas))
	binary.LittleEndian.PutUint32(d[0:4], pushTag)
	binary.LittleEndian.PutUint16(d[4:6], timeout)
	d[7] = byte(len(deltas))
	return append(d, deltas...)
}

// request sends a direct REQ and returns the decrypted reply, or nil if none.
func request(t *testing.T, n *RepeaterNode, ct *captureTransport, client *crypto.KeyPair, ts uint32, reqType uint8, data []byte) []byte {
	t.Helper()
	before := countResponses(ct)
	n.base.processPacket(buildRepeaterReq(t, n, client, ts, reqType, data), transport.PacketSourceMQTT)
	if countResponses(ct) == before {
		return nil
	}
	return decryptRepeaterResponse(t, n, client, lastResponse(ct))
}

// push runs one telemetry check and returns the pushed packet, or nil.
func push(n *RepeaterNode, ct *captureTransport) *codec.Packet {
	before := countResponses(ct)
	n.pushTelemetry()
	if countResponses(ct) == before {
		return nil
	}
	return lastResponse(ct)
}

func TestRepeaterSubscribe_DefaultRegion(t *testing.T) {
	n, ct, client, sensor := newSubRepeater(t)

	resp := request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(0xAABBCCDD, 7200, tempDelta))
	if resp == nil {
		t.Fatal("expected a subscribe reply")
	}
	if tag := binary.LittleEndian.Uint32(resp[0:4]); tag != 200 {
		t.Errorf("tag = %d, want 200", tag)
	}
	if secs := binary.LittleEndian.Uint16(resp[4:6]); secs != 3600 {
		t.Errorf("timeout = %d, want 3600 (the cap)", secs)
	}
	if name := string(resp[8:12]); name != "home" {
		t.Errorf("scope name = %q, want home", name)
	}

	pkt := push(n, ct)
	if pkt == nil {
		t.Fatal("the first reading differs from the empty snapshot, so it should push")
	}
	assertScope(t, pkt, router.TransportKeyFromRegion("#home"))
	pt := decryptRepeaterResponse(t, n, client, pkt)
	if tag := binary.LittleEndian.Uint32(pt[0:4]); tag != 0xAABBCCDD {
		t.Errorf("push tag = %#x, want 0xaabbccdd", tag)
	}
	enc := cayennelpp.NewEncoder()
	enc.AddTemperature(telemetry.ChannelSelf, 20)
	if got := pt[8 : 8+len(enc.Bytes())]; string(got) != string(enc.Bytes()) {
		t.Errorf("pushed telemetry = % x, want % x", got, enc.Bytes())
	}

	sensor.temp = 20.5
	if push(n, ct) != nil {
		t.Error("a move within the delta should not push")
	}
	sensor.temp = 22
	if push(n, ct) == nil {
		t.Error("a move past the delta should push")
	}
}

func TestRepeaterSubscribe_RequestRegion(t *testing.T) {
	n, ct, client, _ := newSubRepeater(t)
	n.ExecuteCLI("region put metro")
	n.ExecuteCLI("region allowf metro")
	metro := router.TransportKeyFromRegion("#metro")

	req := buildRepeaterReq(t, n, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta))
	req.Header = (req.Header &^ codec.PHRouteMask) | codec.RouteTypeTransportFlood
	req.TransportCodes[0] = metro.CalcTransportCode(req)
	n.base.processPacket(req, transport.PacketSourceMQTT)

	ret := lastSent(ct, codec.PayloadTypePath)
	if ret == nil {
		t.Fatal("expected the reply in a PATH return")
	}
	pc, err := codec.ParsePathContent(decryptRepeaterResponse(t, n, client, ret))
	if err != nil {
		t.Fatal(err)
	}
	if name := string(pc.Extra[8:13]); name != "metro" {
		t.Errorf("scope name = %q, want the request's region, metro", name)
	}

	pkt := push(n, ct)
	if pkt == nil {
		t.Fatal("expected a push")
	}
	assertScope(t, pkt, metro)
}

func TestRepeaterSubscribe_Refused(t *testing.T) {
	t.Run("no region", func(t *testing.T) {
		n, ct, client, _ := newSubRepeater(t)
		n.ExecuteCLI("region default <null>")
		resp := request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta))
		if resp == nil || binary.LittleEndian.Uint32(resp[4:8]) != 0 {
			t.Fatalf("reply = % x, want a zero timeout", resp)
		}
		if push(n, ct) != nil {
			t.Error("a refused subscribe should not push")
		}
	})
	t.Run("min deltas too short", func(t *testing.T) {
		n, ct, client, _ := newSubRepeater(t)
		resp := request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta[:2]))
		if resp == nil || binary.LittleEndian.Uint32(resp[4:8]) != 0 {
			t.Fatalf("reply = % x, want a zero timeout", resp)
		}
	})
	t.Run("no telemetry provider", func(t *testing.T) {
		n, ct, client, _ := newSubRepeater(t)
		n.cfg.Telemetry = nil
		resp := request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta))
		if resp == nil || binary.LittleEndian.Uint32(resp[4:8]) != 0 {
			t.Fatalf("reply = % x, want a zero timeout", resp)
		}
		if len(n.subs) != 0 {
			t.Error("subscription stored without a provider")
		}
		if request(t, n, ct, client, 201, codec.ReqTypeUnsubscribe, nil) == nil {
			t.Error("expected an unsubscribe reply")
		}
	})
	t.Run("guest", func(t *testing.T) {
		n, ct, _, _ := newSubRepeater(t)
		guest, _ := crypto.GenerateKeyPair()
		loginPerms(t, n, ct, guest, 100, "guestpw")
		if resp := request(t, n, ct, guest, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta)); resp != nil {
			t.Errorf("a guest got reply % x, want none", resp)
		}
	})
}

func TestRepeaterUnsubscribe(t *testing.T) {
	n, ct, client, _ := newSubRepeater(t)
	request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta))

	resp := request(t, n, ct, client, 201, codec.ReqTypeUnsubscribe, nil)
	if resp == nil {
		t.Fatal("expected an unsubscribe reply")
	}
	if tag := binary.LittleEndian.Uint32(resp[0:4]); tag != 201 {
		t.Errorf("tag = %d, want 201", tag)
	}
	for _, b := range resp[4:12] {
		if b != 0 {
			t.Fatalf("reply = % x, want 8 zero bytes after the tag", resp)
		}
	}
	if push(n, ct) != nil {
		t.Error("no push after unsubscribing")
	}
}

func TestRepeaterSubscribe_Expires(t *testing.T) {
	n, ct, client, _ := newSubRepeater(t)
	request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 10, tempDelta))

	clk := n.base.Clock()
	clk.SetCurrentTime(clk.GetCurrentTime() + 11)
	if push(n, ct) != nil {
		t.Error("an expired subscription should not push")
	}
}

func TestRepeaterSubscribe_EndsWithACLEntry(t *testing.T) {
	n, ct, client, _ := newSubRepeater(t)
	request(t, n, ct, client, 200, codec.ReqTypeSubscribe, subscribeData(1, 60, tempDelta))

	// A fresh login after removal gets a new ACL entry, which firmware would
	// have zeroed, subscription included.
	if err := n.acl.RemoveClient(clientID(client)); err != nil {
		t.Fatal(err)
	}
	loginPerms(t, n, ct, client, 300, "ropw")
	if push(n, ct) != nil {
		t.Error("a new ACL entry should start unsubscribed")
	}
}

func TestDefaultRegion_ScopesOwnFloods(t *testing.T) {
	n, ct, client, _ := newSubRepeater(t)
	home := router.TransportKeyFromRegion("#home")

	n.AdvertScheduler().SendNow(true)
	assertScope(t, lastSent(ct, codec.PayloadTypeAdvert), home)

	// SendToContact (room pushes) floods in the default region without a path.
	if err := n.base.SendToContact(clientID(client), codec.PayloadTypeTxtMsg, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	assertScope(t, lastSent(ct, codec.PayloadTypeTxtMsg), home)

	n.ExecuteCLI("region default <null>")
	n.AdvertScheduler().SendNow(true)
	assertScope(t, lastSent(ct, codec.PayloadTypeAdvert), router.TransportKey{})
}
