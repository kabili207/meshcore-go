package node

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/transport"
)

// newAutoAddCompanion returns a companion whose store holds maxContacts, and
// the events it emits.
func newAutoAddCompanion(t *testing.T, maxContacts int) (*CompanionNode, *eventCollector) {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCompanion(CompanionConfig{
		PrivateKey: ed25519.PrivateKey(kp.PrivateKey),
		Contacts:   contact.NewManager(kp.PrivateKey, contact.ManagerConfig{MaxContacts: maxContacts}),
	})
	if err != nil {
		t.Fatal(err)
	}
	col := &eventCollector{}
	c.OnEvent(col.handler)
	return c, col
}

// heardAdvert delivers a signed advert from a new node of nodeType that crossed
// hops relays, and returns the node's ID.
func heardAdvert(t *testing.T, c *CompanionNode, nodeType uint8, hops int) core.MeshCoreID {
	t.Helper()
	peer := peerKeyPair(t)
	return reAdvert(t, c, peer, nodeType, hops, uint32(time.Now().Unix()))
}

func reAdvert(t *testing.T, c *CompanionNode, peer *crypto.KeyPair, nodeType uint8, hops int, ts uint32) core.MeshCoreID {
	t.Helper()
	var pub [32]byte
	copy(pub[:], peer.PublicKey)
	appData := &codec.AdvertAppData{NodeType: nodeType, Name: "node"}
	sig, err := crypto.SignAdvert(peer.PrivateKey, pub, ts, codec.BuildAdvertAppData(appData))
	if err != nil {
		t.Fatal(err)
	}
	pkt := codec.NewPacket(codec.PayloadTypeAdvert, codec.RouteTypeFlood, codec.BuildAdvertPayload(pub, ts, sig, appData))
	pkt.Path = make([]byte, hops)
	for i := range pkt.Path {
		pkt.Path[i] = byte(0x10 + i)
	}
	pkt.PathLen = uint8(hops)
	c.base.processPacket(pkt, transport.PacketSourceMQTT)
	return core.MeshCoreID(pub)
}

func lastAdvertEvent(t *testing.T, col *eventCollector) *event.AdvertReceived {
	t.Helper()
	evts := col.get()
	for i := len(evts) - 1; i >= 0; i-- {
		if e, ok := evts[i].(*event.AdvertReceived); ok {
			return e
		}
	}
	t.Fatal("no AdvertReceived event")
	return nil
}

// Firmware BaseChatMesh::onAdvertRecv: a node auto-add declines is still
// reported to the app as a new advert, and is not stored.
func TestAutoAddPolicy(t *testing.T) {
	tests := []struct {
		name      string
		policy    *AutoAddPolicy
		nodeType  uint8
		hops      int
		wantStore bool
	}{
		{"no policy adds all", nil, codec.NodeTypeChat, 5, true},
		{"auto mode adds any type", &AutoAddPolicy{}, codec.NodeTypeSensor, 0, true},
		{"manual mode, type allowed", &AutoAddPolicy{Manual: true, Types: []uint8{codec.NodeTypeRepeater}}, codec.NodeTypeRepeater, 0, true},
		{"manual mode, type not allowed", &AutoAddPolicy{Manual: true, Types: []uint8{codec.NodeTypeRepeater}}, codec.NodeTypeChat, 0, false},
		{"manual mode, no types", &AutoAddPolicy{Manual: true}, codec.NodeTypeChat, 0, false},
		{"within max hops", &AutoAddPolicy{MaxHops: 2}, codec.NodeTypeChat, 1, true},
		{"at max hops", &AutoAddPolicy{MaxHops: 2}, codec.NodeTypeChat, 2, false},
		{"max hops 1 is direct only", &AutoAddPolicy{MaxHops: 1}, codec.NodeTypeChat, 0, true},
		{"max hops applies in manual mode", &AutoAddPolicy{Manual: true, Types: []uint8{codec.NodeTypeChat}, MaxHops: 1}, codec.NodeTypeChat, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, col := newAutoAddCompanion(t, 8)
			c.SetAutoAddPolicy(tc.policy)
			id := heardAdvert(t, c, tc.nodeType, tc.hops)

			stored := c.base.Contacts().GetByPubKey(id) != nil
			if stored != tc.wantStore {
				t.Errorf("stored = %v, want %v", stored, tc.wantStore)
			}
			e := lastAdvertEvent(t, col)
			if !e.IsNew || e.Stored != tc.wantStore || e.Contact == nil || e.Contact.ID != id {
				t.Errorf("event IsNew %v Stored %v Contact %v, want true %v non-nil", e.IsNew, e.Stored, e.Contact != nil, tc.wantStore)
			}
		})
	}
}

// The policy only gates new nodes: a known contact keeps updating.
func TestAutoAddPolicy_KnownContactUpdates(t *testing.T) {
	c, col := newAutoAddCompanion(t, 8)
	peer := peerKeyPair(t)
	ts := uint32(time.Now().Unix())
	id := reAdvert(t, c, peer, codec.NodeTypeChat, 0, ts)

	c.SetAutoAddPolicy(&AutoAddPolicy{Manual: true})
	reAdvert(t, c, peer, codec.NodeTypeChat, 0, ts+1)
	e := lastAdvertEvent(t, col)
	if e.IsNew || !e.Stored {
		t.Errorf("re-advert: IsNew %v Stored %v, want false true", e.IsNew, e.Stored)
	}
	if got := c.base.Contacts().GetByPubKey(id).LastAdvertTimestamp; got != ts+1 {
		t.Errorf("last advert = %d, want %d", got, ts+1)
	}
}

func TestAutoAddPolicy_ContactsFull(t *testing.T) {
	c, col := newAutoAddCompanion(t, 1)
	first := heardAdvert(t, c, codec.NodeTypeChat, 0)

	second := heardAdvert(t, c, codec.NodeTypeChat, 0)
	if c.base.Contacts().GetByPubKey(second) != nil {
		t.Fatal("second node stored in a full store without overwrite")
	}
	if e := lastAdvertEvent(t, col); !e.IsNew || e.Stored {
		t.Errorf("full: IsNew %v Stored %v, want true false", e.IsNew, e.Stored)
	}
	if _, ok := col.last().(*event.ContactsFull); !ok {
		t.Errorf("last event = %T, want *event.ContactsFull", col.last())
	}

	c.SetAutoAddPolicy(&AutoAddPolicy{OverwriteWhenFull: true})
	third := heardAdvert(t, c, codec.NodeTypeChat, 0)
	if c.base.Contacts().GetByPubKey(third) == nil || c.base.Contacts().GetByPubKey(first) != nil {
		t.Error("with OverwriteWhenFull the new node should replace the oldest")
	}
}

func TestAutoAddPolicy_Copied(t *testing.T) {
	c, _ := newAutoAddCompanion(t, 8)
	p := &AutoAddPolicy{Manual: true, Types: []uint8{codec.NodeTypeChat}}
	c.SetAutoAddPolicy(p)
	p.Types[0] = codec.NodeTypeRepeater
	if got := c.AutoAddPolicy().Types[0]; got != codec.NodeTypeChat {
		t.Errorf("stored policy changed with the caller's slice: type %d", got)
	}
}

// Firmware's importContact loops the advert back as if received, so the
// auto-add policy applies and a repeat import is not taken for a duplicate.
func TestImportAdvert(t *testing.T) {
	c, col := newAutoAddCompanion(t, 10)
	c.SetAutoAddPolicy(&AutoAddPolicy{Manual: true})
	peer := peerKeyPair(t)
	raw := buildRepeaterAdvert(t, peer, 500, codec.NodeTypeChat).WriteTo()
	id := core.MeshCoreID(peer.PublicKey)

	if err := c.base.ImportAdvert(raw); err != nil {
		t.Fatal(err)
	}
	if e := lastAdvertEvent(t, col); e.Stored || c.base.Contacts().GetByPubKey(id) != nil {
		t.Error("manual mode imported the contact, want it only reported")
	}

	c.SetAutoAddPolicy(nil)
	if err := c.base.ImportAdvert(raw); err != nil {
		t.Fatal(err)
	}
	if c.base.Contacts().GetByPubKey(id) == nil {
		t.Error("second import did not add the contact")
	}

	notAdvert := append([]byte{codec.PayloadTypeTxtMsg << codec.PHTypeShift}, raw[1:]...)
	if err := c.base.ImportAdvert(notAdvert); err == nil {
		t.Error("a TXT_MSG packet was imported as an advert")
	}
}
