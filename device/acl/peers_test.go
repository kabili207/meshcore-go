package acl

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/contact"
)

type mapPersistence struct {
	saved  map[core.MeshCoreID]Client
	loaded []*Client
}

func newMapPersistence() *mapPersistence {
	return &mapPersistence{saved: map[core.MeshCoreID]Client{}}
}

func (m *mapPersistence) Load() ([]*Client, error) { return m.loaded, nil }
func (m *mapPersistence) Save(c *Client) error     { m.saved[c.ID] = *c; return nil }
func (m *mapPersistence) Delete(id core.MeshCoreID) error {
	delete(m.saved, id)
	return nil
}

func TestMemoryStore_SavedByDefault(t *testing.T) {
	clients := []Client{
		{ID: core.MeshCoreID{1}, Permissions: codec.PermACLAdmin},
		{ID: core.MeshCoreID{2}, Permissions: codec.PermACLReadWrite},
		{ID: core.MeshCoreID{3}, Permissions: codec.PermACLReadOnly},
		{ID: core.MeshCoreID{4}, Permissions: codec.PermACLGuest},
		{ID: core.MeshCoreID{5}, Permissions: codec.PermACLReadOnly, Shared: true},
	}
	for _, tc := range []struct {
		name string
		opts []Option
		want []byte
	}{
		{"default", nil, []byte{1, 2, 3}},
		{"admin filter", []Option{WithPersistFilter((*Client).IsAdmin)}, []byte{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newMapPersistence()
			s := NewMemoryStore(10, append([]Option{WithPersistence(p)}, tc.opts...)...)
			for i := range clients {
				if _, err := s.AddClient(&clients[i]); err != nil {
					t.Fatal(err)
				}
			}
			if len(p.saved) != len(tc.want) {
				t.Errorf("saved %d clients, want %d", len(p.saved), len(tc.want))
			}
			for _, b := range tc.want {
				if _, ok := p.saved[core.MeshCoreID{b}]; !ok {
					t.Errorf("client %d not saved", b)
				}
			}
		})
	}
}

func TestMemoryStore_LoadZeroesActivity(t *testing.T) {
	p := newMapPersistence()
	p.loaded = []*Client{{ID: core.MeshCoreID{1}, Permissions: codec.PermACLAdmin, LastActivity: 500}}
	s := NewMemoryStore(4, WithPersistence(p))
	c := s.GetClient(core.MeshCoreID{1})
	if c == nil {
		t.Fatal("loaded client missing")
	}
	if c.LastActivity != 0 {
		t.Errorf("LastActivity = %d, want 0", c.LastActivity)
	}
}

func TestApplyPermissions(t *testing.T) {
	full := core.MeshCoreID{0xAB, 0xCD}
	s := NewMemoryStore(4)
	if _, err := s.AddClient(&Client{
		ID: full, Permissions: codec.PermACLReadOnly, Shared: true, OutPathLen: 1, OutPath: []byte{9},
	}); err != nil {
		t.Fatal(err)
	}

	if ApplyPermissions(s, full[:2], codec.PermACLAdmin) {
		t.Error("a partial key must not change permissions")
	}
	if !ApplyPermissions(s, full[:], codec.PermACLAdmin) {
		t.Fatal("full key rejected")
	}
	c := s.GetClient(full)
	if !c.IsAdmin() || c.Shared || c.OutPathLen != 1 {
		t.Errorf("updated client = %+v, want admin, not shared, path kept", c)
	}

	other := core.MeshCoreID{0x11}
	if !ApplyPermissions(s, other[:], codec.PermACLReadWrite) {
		t.Fatal("adding a client failed")
	}
	if c := s.GetClient(other); c == nil || c.OutPathLen != PathUnknown {
		t.Errorf("added client = %+v, want unknown path", c)
	}

	if !ApplyPermissions(s, full[:1], codec.PermACLGuest) {
		t.Fatal("guest role by prefix should remove the client")
	}
	if s.GetClient(full) != nil {
		t.Error("client still present after removal")
	}
	if ApplyPermissions(s, full[:1], codec.PermACLGuest) {
		t.Error("removing a missing client should fail")
	}
}

func TestSyncPeers(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	peers := contact.NewManager(priv, contact.ManagerConfig{MaxContacts: 10})
	stale, kept, added := core.MeshCoreID{1}, core.MeshCoreID{2}, core.MeshCoreID{3}
	for _, id := range []core.MeshCoreID{stale, kept} {
		if _, err := peers.AddContact(&contact.ContactInfo{ID: id, OutPathLen: contact.PathUnknown}); err != nil {
			t.Fatal(err)
		}
	}

	s := NewMemoryStore(4)
	s.AddClient(&Client{ID: kept, OutPathLen: 1, OutPath: []byte{7}})
	s.AddClient(&Client{ID: added, OutPathLen: 2, OutPath: []byte{5, 6}})

	if err := SyncPeers(s, peers, 100); err != nil {
		t.Fatal(err)
	}
	if peers.GetByPubKey(stale) != nil {
		t.Error("a peer that is not a client should be removed")
	}
	if ct := peers.GetByPubKey(kept); ct == nil || ct.OutPathLen != contact.PathUnknown {
		t.Errorf("existing peer should be left alone, got %+v", ct)
	}
	ct := peers.GetByPubKey(added)
	if ct == nil || ct.OutPathLen != 2 || !bytes.Equal(ct.OutPath, []byte{5, 6}) {
		t.Errorf("new peer = %+v, want the client's saved path", ct)
	}
}

func TestRecordPath(t *testing.T) {
	p := newMapPersistence()
	s := NewMemoryStore(4, WithPersistence(p))
	id := core.MeshCoreID{1}
	s.AddClient(&Client{ID: id, Permissions: codec.PermACLAdmin, OutPathLen: PathUnknown})

	RecordPath(s, id, 2, []byte{3, 4}, 50)
	RecordPath(s, core.MeshCoreID{9}, 1, []byte{1}, 50)

	c := s.GetClient(id)
	if c.OutPathLen != 2 || !bytes.Equal(c.OutPath, []byte{3, 4}) || c.LastActivity != 50 {
		t.Errorf("client = %+v, want path 0304 and activity 50", c)
	}
	if saved := p.saved[id]; !bytes.Equal(saved.OutPath, []byte{3, 4}) {
		t.Errorf("saved path = %x, want 0304", saved.OutPath)
	}
	if s.Count() != 1 {
		t.Error("RecordPath must not add unknown clients")
	}
}
