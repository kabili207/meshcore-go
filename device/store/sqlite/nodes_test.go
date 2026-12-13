package sqlite

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/nodedir"
)

func nodeID(b byte) core.MeshCoreID {
	var id core.MeshCoreID
	id[0] = b
	return id
}

func TestNodesRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.db")
	s := open(t, path)
	heard := time.UnixMilli(1_790_000_000_123)
	lat, lon := 45.5, -122.6
	want := nodedir.Node{ID: nodeID(1), Name: "Alice", Type: codec.NodeTypeChat, Lat: &lat, Lon: &lon,
		AdvertTimestamp: 100, LastHeard: heard, HopCount: 2, Advert: []byte{0x11, 0x00, 0xAA}}
	if err := s.SaveNode(&want); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNode(&nodedir.Node{ID: nodeID(2), Name: "Bob", LastHeard: heard}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = open(t, path)
	got, err := s.GetNode(nodeID(1))
	if err != nil || got == nil {
		t.Fatalf("GetNode: %v %v", got, err)
	}
	if got.Name != "Alice" || got.Type != codec.NodeTypeChat || *got.Lat != lat || *got.Lon != lon ||
		got.AdvertTimestamp != 100 || !got.LastHeard.Equal(heard) || got.HopCount != 2 ||
		!bytes.Equal(got.Advert, want.Advert) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if bob, _ := s.GetNode(nodeID(2)); bob == nil || bob.Lat != nil || bob.Advert != nil {
		t.Errorf("Bob = %+v, want no location or advert", bob)
	}
	if n, err := s.GetNode(nodeID(3)); n != nil || err != nil {
		t.Errorf("unknown node: %v %v", n, err)
	}
}

func TestGetNodeByName(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "c.db"))
	save := func(b byte, nodeType uint8, minutes int) {
		t.Helper()
		n := &nodedir.Node{ID: nodeID(b), Name: "Base", Type: nodeType, LastHeard: time.UnixMilli(0).Add(time.Duration(minutes) * time.Minute)}
		if err := s.SaveNode(n); err != nil {
			t.Fatal(err)
		}
	}
	save(1, codec.NodeTypeChat, 1)
	save(2, codec.NodeTypeRepeater, 60)
	if n, _ := s.GetNodeByName("Base"); n == nil || n.ID != nodeID(1) {
		t.Errorf("got %v, want the companion over a newer repeater", n)
	}
	save(3, codec.NodeTypeChat, 30)
	if n, _ := s.GetNodeByName("Base"); n == nil || n.ID != nodeID(3) {
		t.Errorf("got %v, want the companion heard most recently", n)
	}
	if n, err := s.GetNodeByName("Nobody"); n != nil || err != nil {
		t.Errorf("unknown name: %v %v", n, err)
	}
}

// A database from before the nodes table keeps its contacts when upgraded.
func TestMigrateAddsNodesKeepingContacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	id := nodeID(9)
	for _, stmt := range []string{
		migrations[0],
		`INSERT INTO contacts VALUES (?, 'Kept', 1, 0, 0, NULL, 0, 0, 0, 0, 0)`,
		`PRAGMA user_version = 1`,
	} {
		var args []any
		if strings.HasPrefix(stmt, "INSERT") {
			args = []any{id[:]}
		}
		if _, err := db.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s := open(t, path)
	contacts, err := s.Load()
	if err != nil || len(contacts) != 1 || contacts[0].Name != "Kept" {
		t.Fatalf("contacts after migrating: %v %v", contacts, err)
	}
	if err := s.SaveNode(&nodedir.Node{ID: nodeID(1), Name: "New"}); err != nil {
		t.Errorf("nodes table missing after migrating: %v", err)
	}
}

func TestNodeSavesAfterCloseAreIgnored(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "c.db"))
	s.Close()
	if err := s.SaveNode(&nodedir.Node{ID: nodeID(1)}); err != nil {
		t.Errorf("SaveNode after Close: %v", err)
	}
}

// Same cases as nodedir's TestMemory_PruneNodes: five nodes heard 4h to 0h
// before base, cutoff 1h before base.
func TestPruneNodes(t *testing.T) {
	base := time.UnixMilli(1_790_000_000_000)
	for _, tc := range []struct {
		name   string
		keep   int
		remain []byte
	}{
		{"no limit removes every stale node", 0, []byte{4, 5}},
		{"stops at the limit, oldest first", 3, []byte{3, 4, 5}},
		{"never removes a recent node", 1, []byte{4, 5}},
		{"under the limit removes nothing", 10, []byte{1, 2, 3, 4, 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t, filepath.Join(t.TempDir(), "c.db"))
			for i := range byte(5) {
				n := &nodedir.Node{ID: nodeID(i + 1), Name: "N", LastHeard: base.Add(time.Duration(int(i)-4) * time.Hour)}
				if err := s.SaveNode(n); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := s.PruneNodes(base.Add(-time.Hour), tc.keep); n != 5-len(tc.remain) || err != nil {
				t.Fatalf("pruned %d (err %v), want %d", n, err, 5-len(tc.remain))
			}
			for _, k := range tc.remain {
				if got, _ := s.GetNode(nodeID(k)); got == nil {
					t.Errorf("node %d pruned", k)
				}
			}
		})
	}
}
