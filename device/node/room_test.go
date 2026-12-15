package node

import (
	"crypto/ed25519"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/room"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/transport"
)

// newTestRoom builds a minimal RoomNode through NewRoom, the same path
// production callers use. It deliberately leaves Room.Router unset so the router
// must be threaded in by NewRoom itself (roomCfg.Router = base.Router).
func newTestRoom(t *testing.T) *RoomNode {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	priv := ed25519.PrivateKey(kp.PrivateKey)
	n, err := NewRoom(RoomConfig{
		PrivateKey: priv,
		Contacts:   contact.NewManager(priv, contact.ManagerConfig{}),
		Room: room.ServerConfig{
			AdminPassword: "adminpw",
			Clients:       room.NewMemoryClientStore(20),
			Posts:         room.NewMemoryPostStore(100),
		},
	})
	if err != nil {
		t.Fatalf("new room: %v", err)
	}
	return n
}

// TestNewRoom_RouterCLIKeys is a regression test for a nil-pointer panic where
// NewRoom failed to thread the base node's router into the room server's
// ServerConfig. The router-backed CLI keys (path.hash.mode, loop.detect,
// flood.max) dereference ServerConfig.Router, so a server built via NewRoom
// panicked on set/load for those keys. The existing room package tests build
// room.Server directly and set Router themselves, so they never covered this.
func TestNewRoom_RouterCLIKeys(t *testing.T) {
	srv := newTestRoom(t).Server()

	// LoadConfig routes through the same ConfigKey.Set a CLI "set" uses. Before
	// the fix this panicked with a nil Router receiver.
	if err := srv.LoadConfig("path.hash.mode", "2"); err != nil {
		t.Fatalf("LoadConfig(path.hash.mode): %v", err)
	}
	if got, ok := srv.GetConfig("path.hash.mode"); !ok || got != "2" {
		t.Errorf("path.hash.mode = %q (ok=%v), want \"2\"", got, ok)
	}

	// The other router-backed keys must not panic either.
	for _, kv := range []struct{ key, val string }{
		{"loop.detect", "strict"},
		{"flood.max", "48"},
	} {
		if err := srv.LoadConfig(kv.key, kv.val); err != nil {
			t.Errorf("LoadConfig(%s=%s): %v", kv.key, kv.val, err)
		}
	}
}

// Firmware's room server doesn't forward (disable_fwd = 1 by default, and v1.18
// refuses "set repeat on"), so a RoomNode doesn't either unless asked to.
func TestRoomNode_DoesNotForwardByDefault(t *testing.T) {
	kp, _ := crypto.GenerateKeyPair()
	rn, err := NewRoom(RoomConfig{PrivateKey: ed25519.PrivateKey(kp.PrivateKey)})
	if err != nil {
		t.Fatal(err)
	}
	if rn.base.Router.GetForwardPackets() {
		t.Error("room node forwards packets by default")
	}

	on := true
	rn, err = NewRoom(RoomConfig{PrivateKey: ed25519.PrivateKey(kp.PrivateKey), ForwardPackets: &on})
	if err != nil {
		t.Fatal(err)
	}
	if !rn.base.Router.GetForwardPackets() {
		t.Error("explicit ForwardPackets=true was not honored")
	}
}

// The room server's name key and the advert builder share one AppData, so a
// configured name shows in "get name" and a CLI change reaches the next advert.
func TestNewRoom_NameSharedWithAdvert(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewRoom(RoomConfig{
		PrivateKey: ed25519.PrivateKey(kp.PrivateKey),
		Name:       "AdvertName",
		Room:       room.ServerConfig{Clients: room.NewMemoryClientStore(4), Posts: room.NewMemoryPostStore(4)},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := n.Server()
	if got := srv.ExecuteCLI("get name"); got != "> AdvertName" {
		t.Errorf("get name = %q, want AdvertName", got)
	}
	if got := srv.ExecuteCLI("set name Renamed"); got != "OK" {
		t.Fatalf("set name = %q", got)
	}

	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)
	n.AdvertScheduler().SendNow(false)
	sent := ct.snapshot()
	if len(sent) != 1 {
		t.Fatalf("sent %d packets, want the advert", len(sent))
	}
	adv, err := codec.ParseAdvertPayload(sent[0].Payload)
	if err != nil || adv.AppData == nil || adv.AppData.Name != "Renamed" {
		t.Errorf("advert = %+v, %v; want name Renamed", adv, err)
	}
}

// Firmware's room server defaults to af 1.0, txdelay 0.5 and direct.txdelay 0.2,
// and has the txdelay keys through CommonCLI.
func TestNewRoom_RadioDefaults(t *testing.T) {
	srv := newTestRoom(t).Server()
	for key, want := range map[string]string{"af": "1.0", "txdelay": "0.5", "direct.txdelay": "0.1999999"} { // firmware's ftoa of 0.2f
		if got, ok := srv.GetConfig(key); !ok || got != want {
			t.Errorf("%s = %q (%v), want %q", key, got, ok, want)
		}
	}
	if got := srv.ExecuteCLI("set ro.password guestpw"); got != "OK" {
		t.Errorf("set ro.password = %q", got)
	}
	if got := srv.ExecuteCLI("password guestpw"); got != "Error, must differ from guest and ro passwords" {
		t.Errorf("password clashing with ro = %q", got)
	}
}

// Firmware's room server forwards floods whatever its region map says.
func TestRoom_RegionMapDoesNotGateForwarding(t *testing.T) {
	n := newTestRoom(t)
	rm := router.NewRegionMap(nil)
	rm.Wildcard().Flags = router.RegionDenyFlood
	n.base.Router.SetRegionMap(rm)
	n.base.Router.SetForwardPackets(true)
	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)

	pkt := codec.NewPacket(codec.PayloadTypeTxtMsg, codec.RouteTypeFlood, make([]byte, 20))
	n.base.Router.HandlePacket(pkt, transport.PacketSourceSerial)
	if len(ct.snapshot()) != 1 {
		t.Errorf("sent %d packets, want the flood forwarded", len(ct.snapshot()))
	}
}

func TestNewRoom_AdvertLocAndBoard(t *testing.T) {
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	lat, lon := 45.5, -122.6
	n, err := NewRoom(RoomConfig{
		PrivateKey:      ed25519.PrivateKey(kp.PrivateKey),
		Lat:             &lat,
		Lon:             &lon,
		CurrentLocation: func() (float64, float64) { return 1.5, 2.5 },
		Room: room.ServerConfig{
			Clients: room.NewMemoryClientStore(4),
			Posts:   room.NewMemoryPostStore(4),
			Model:   "test-board",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := n.Server()
	if got := srv.ExecuteCLI("board"); got != "test-board" {
		t.Errorf("board = %q", got)
	}
	if got := srv.ExecuteCLI("get advert.loc"); got != "> prefs" {
		t.Errorf("get advert.loc = %q, want firmware's default", got)
	}
	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)
	for _, tt := range []struct {
		policy   string
		lat, lon float64
	}{{"prefs", lat, lon}, {"share", 1.5, 2.5}} {
		if got := srv.ExecuteCLI("set advert.loc " + tt.policy); got != "OK" {
			t.Fatalf("set advert.loc %s = %q", tt.policy, got)
		}
		n.AdvertScheduler().SendNow(false)
		sent := ct.snapshot()
		adv, err := codec.ParseAdvertPayload(sent[len(sent)-1].Payload)
		if err != nil || adv.AppData.Lat == nil || *adv.AppData.Lat != tt.lat || *adv.AppData.Lon != tt.lon {
			t.Errorf("%s: advert = %+v, %v; want %v,%v", tt.policy, adv.AppData, err, tt.lat, tt.lon)
		}
	}
}
