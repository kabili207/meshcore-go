package acl

import (
	"bytes"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
)

func TestMemoryStore_UpdateWithStoredPointerKeepsPath(t *testing.T) {
	s := NewMemoryStore(4)
	stored, err := s.AddClient(&Client{ID: core.MeshCoreID{0x01}, OutPathLen: 2, OutPath: []byte{0x0A, 0x0B}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateClient(stored); err != nil {
		t.Fatal(err)
	}
	if want := []byte{0x0A, 0x0B}; !bytes.Equal(stored.OutPath, want) {
		t.Errorf("OutPath = %x, want %x", stored.OutPath, want)
	}
}

// fillStore fills a store exactly, giving client i the ID i+1 and older
// activity the earlier it is listed.
func fillStore(t *testing.T, clients ...Client) *MemoryStore {
	t.Helper()
	s := NewMemoryStore(len(clients))
	for i := range clients {
		c := clients[i]
		c.ID = core.MeshCoreID{byte(i + 1)}
		c.LastActivity = uint32(10 * (i + 1))
		if _, err := s.AddClient(&c); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestMemoryStore_EvictsUnsavedFirst(t *testing.T) {
	s := fillStore(t,
		Client{Permissions: codec.PermACLReadWrite},              // saved, oldest
		Client{Permissions: codec.PermACLReadOnly, Shared: true}, // shared login
		Client{Permissions: codec.PermACLReadWrite},              // saved
	)
	if _, err := s.AddClient(&Client{ID: core.MeshCoreID{9}, Permissions: codec.PermACLAdmin}); err != nil {
		t.Fatal(err)
	}
	if s.GetClient(core.MeshCoreID{2}) != nil {
		t.Error("the shared entry should have been evicted")
	}
	if s.GetClient(core.MeshCoreID{1}) == nil {
		t.Error("the oldest saved entry was evicted ahead of an unsaved one")
	}
}

func TestMemoryStore_SharedNeverEvictsSaved(t *testing.T) {
	s := fillStore(t,
		Client{Permissions: codec.PermACLReadWrite},
		Client{Permissions: codec.PermACLAdmin},
		Client{Permissions: codec.PermACLReadOnly},
	)
	_, err := s.AddClient(&Client{ID: core.MeshCoreID{9}, Permissions: codec.PermACLReadOnly, Shared: true})
	if err != ErrClientsFull {
		t.Fatalf("AddClient error = %v, want ErrClientsFull", err)
	}

	// A non-shared login still evicts the oldest non-admin.
	if _, err := s.AddClient(&Client{ID: core.MeshCoreID{9}, Permissions: codec.PermACLAdmin}); err != nil {
		t.Fatal(err)
	}
	if s.GetClient(core.MeshCoreID{1}) != nil {
		t.Error("the oldest non-admin should have been evicted")
	}
}
