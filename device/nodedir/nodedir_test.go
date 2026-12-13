package nodedir

import (
	"bytes"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/event"
)

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func advert(key byte, name string, nodeType uint8, ts uint32) *event.AdvertReceived {
	adv := &codec.AdvertPayload{Timestamp: ts, AppData: &codec.AdvertAppData{Name: name, NodeType: nodeType}}
	adv.PubKey[0] = key
	return &event.AdvertReceived{Advert: adv}
}

func id(key byte) core.MeshCoreID {
	var i core.MeshCoreID
	i[0] = key
	return i
}

func newTestDirectory(store Store) (*Directory, *time.Time) {
	now := t0
	d := New(store, Config{})
	d.now = func() time.Time { return now }
	return d, &now
}

func TestRecord(t *testing.T) {
	d, now := newTestDirectory(NewMemory(0))

	e := advert(1, "Alice", codec.NodeTypeChat, 100)
	lat, lon := 45.5, -122.6
	e.Advert.AppData.Lat, e.Advert.AppData.Lon = &lat, &lon
	e.RawPacket = &codec.Packet{PathLen: codec.PathInfo{HashSize: 1, HopCount: 3}.ToWireByte()}
	n, changed, err := d.Record(e)
	if err != nil || !changed {
		t.Fatalf("first advert: changed=%v err=%v", changed, err)
	}
	if n.Name != "Alice" || n.HopCount != 3 || *n.Lat != lat || *n.Lon != lon || !n.LastHeard.Equal(t0) {
		t.Errorf("recorded %+v", n)
	}

	*now = t0.Add(time.Minute)
	for _, ts := range []uint32{100, 99} {
		if _, changed, _ := d.Record(advert(1, "Mallory", codec.NodeTypeChat, ts)); changed {
			t.Errorf("advert with timestamp %d replaced one from 100", ts)
		}
	}
	if got, _ := d.Get(id(1)); got.Name != "Alice" {
		t.Errorf("name = %q after replays, want Alice", got.Name)
	}

	if _, changed, _ := d.Record(advert(1, "Alice2", codec.NodeTypeChat, 101)); !changed {
		t.Error("newer advert not recorded")
	}
	got, _ := d.Get(id(1))
	if got.Name != "Alice2" || got.Lat != nil || !got.LastHeard.Equal(*now) {
		t.Errorf("after rename: %+v, want Alice2 with no location", got)
	}
}

func TestRecord_SkipsNamelessAdverts(t *testing.T) {
	d, _ := newTestDirectory(NewMemory(0))
	if n, changed, err := d.Record(advert(1, "", codec.NodeTypeChat, 1)); n != nil || changed || err != nil {
		t.Errorf("nameless advert: %v %v %v", n, changed, err)
	}
	d.HandleEvent(&event.AdvertReceived{})
	d.HandleEvent(&event.TextMessageReceived{})
}

func TestGetByName_PrefersCompanionsThenRecent(t *testing.T) {
	d, now := newTestDirectory(NewMemory(0))
	d.HandleEvent(advert(1, "Base", codec.NodeTypeChat, 1))
	*now = t0.Add(time.Hour)
	d.HandleEvent(advert(2, "Base", codec.NodeTypeRepeater, 1))
	if n, _ := d.GetByName("Base"); n == nil || n.ID != id(1) {
		t.Errorf("got %v, want the companion over a newer repeater", n)
	}

	d.HandleEvent(advert(3, "Base", codec.NodeTypeChat, 1))
	if n, _ := d.GetByName("Base"); n == nil || n.ID != id(3) {
		t.Errorf("got %v, want the companion heard most recently", n)
	}
	if n, _ := d.GetByName("Nobody"); n != nil {
		t.Errorf("unknown name gave %v", n)
	}
}

func TestMemory_EvictsLeastRecentlyHeard(t *testing.T) {
	m := NewMemory(2)
	for i := range byte(3) {
		if err := m.SaveNode(&Node{ID: id(i + 1), LastHeard: t0.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if m.Len() != 2 {
		t.Fatalf("len %d, want 2", m.Len())
	}
	if n, _ := m.GetNode(id(1)); n != nil {
		t.Error("oldest node kept")
	}
	// Updating a held node never evicts.
	if err := m.SaveNode(&Node{ID: id(2), LastHeard: t0.Add(time.Hour)}); err != nil || m.Len() != 2 {
		t.Errorf("update changed len to %d", m.Len())
	}
	if n, _ := m.GetNode(id(3)); n == nil {
		t.Error("update evicted another node")
	}
}

func TestMemory_ReturnsCopies(t *testing.T) {
	m := NewMemory(0)
	lat, lon := 1.0, 2.0
	n := &Node{ID: id(1), Name: "A", Lat: &lat, Lon: &lon}
	_ = m.SaveNode(n)
	n.Name, lat = "changed", 9

	got, _ := m.GetNode(id(1))
	if got.Name != "A" || *got.Lat != 1 {
		t.Errorf("stored node changed with the caller's: %+v", got)
	}
	got.Name = "changed"
	if again, _ := m.GetNode(id(1)); again.Name != "A" {
		t.Error("stored node changed through a returned copy")
	}
}

// Firmware BaseChatMesh::onAdvertRecv saves the advert as a flood without
// transport codes, keeping the path it arrived on.
func TestRecord_SavesAdvertAsFirmwareDoes(t *testing.T) {
	d, _ := newTestDirectory(NewMemory(0))
	e := advert(1, "Alice", codec.NodeTypeChat, 1)
	e.RawPacket = &codec.Packet{
		Header:         codec.PayloadTypeAdvert<<codec.PHTypeShift | codec.RouteTypeTransportFlood,
		TransportCodes: [2]uint16{0x1234, 0},
		PathLen:        codec.PathInfo{HashSize: 1, HopCount: 2}.ToWireByte(),
		PathHashSize:   1,
		Path:           []byte{0xA1, 0xB2},
		Payload:        []byte{1, 2, 3, 4},
	}
	d.HandleEvent(e)

	var got codec.Packet
	if err := got.ReadFrom(d.Advert(id(1))); err != nil {
		t.Fatal(err)
	}
	if got.RouteType() != codec.RouteTypeFlood || got.HasTransportCodes() ||
		!bytes.Equal(got.Path, []byte{0xA1, 0xB2}) || !bytes.Equal(got.Payload, []byte{1, 2, 3, 4}) {
		t.Errorf("saved %+v, want a flood with the path and payload as heard", got)
	}
	if e.RawPacket.RouteType() != codec.RouteTypeTransportFlood {
		t.Error("the event's packet was changed")
	}
	if d.Advert(id(2)) != nil {
		t.Error("unknown node has an advert")
	}
}

// pruneCases run against five nodes heard 4h, 3h, 2h, 1h and 0h before base,
// with the cutoff 1h before base: nodes 1-3 are stale.
var pruneCases = []struct {
	name   string
	keep   int
	remain []byte
}{
	{"no limit removes every stale node", 0, []byte{4, 5}},
	{"stops at the limit, oldest first", 3, []byte{3, 4, 5}},
	{"never removes a recent node", 1, []byte{4, 5}},
	{"under the limit removes nothing", 10, []byte{1, 2, 3, 4, 5}},
}

func TestMemory_PruneNodes(t *testing.T) {
	for _, tc := range pruneCases {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMemory(0)
			for i := range byte(5) {
				_ = m.SaveNode(&Node{ID: id(i + 1), LastHeard: t0.Add(time.Duration(int(i)-4) * time.Hour)})
			}
			n, err := m.PruneNodes(t0.Add(-time.Hour), tc.keep)
			if err != nil || n != 5-len(tc.remain) || m.Len() != len(tc.remain) {
				t.Fatalf("pruned %d (err %v), left %d, want %d left", n, err, m.Len(), len(tc.remain))
			}
			for _, k := range tc.remain {
				if got, _ := m.GetNode(id(k)); got == nil {
					t.Errorf("node %d pruned", k)
				}
			}
		})
	}
}

func TestPrune(t *testing.T) {
	m := NewMemory(0)
	d, now := newTestDirectory(m)
	d.HandleEvent(advert(1, "Old", codec.NodeTypeChat, 1))
	*now = t0.Add(DefaultMaxAge)
	d.HandleEvent(advert(2, "Recent", codec.NodeTypeChat, 1))

	*now = t0.Add(DefaultMaxAge + time.Second)
	if n, err := d.Prune(); n != 1 || err != nil {
		t.Fatalf("pruned %d (err %v), want 1", n, err)
	}
	if got, _ := d.Get(id(1)); got != nil {
		t.Error("node unheard for longer than the max age kept")
	}

	limited := New(m, Config{PruneAbove: 1})
	limited.now = func() time.Time { return t0.Add(100 * DefaultMaxAge) }
	if n, _ := limited.Prune(); n != 0 || m.Len() != 1 {
		t.Errorf("pruned %d nodes at the PruneAbove limit, want none", n)
	}

	forever := New(m, Config{MaxAge: -1})
	forever.now = limited.now
	if n, _ := forever.Prune(); n != 0 || m.Len() != 1 {
		t.Errorf("negative max age pruned %d nodes", n)
	}
}
