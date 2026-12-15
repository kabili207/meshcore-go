package acl

import (
	"encoding/binary"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
)

func TestLoginOK(t *testing.T) {
	resp := LoginOK(0x01020304, 2, codec.PermACLReadWrite, 7)
	if len(resp) != LoginResponseSize || binary.LittleEndian.Uint32(resp) != 0x01020304 ||
		resp[4] != codec.RespServerLoginOK || resp[5] != 0 || resp[6] != 2 ||
		resp[7] != codec.PermACLReadWrite || resp[12] != 7 {
		t.Errorf("LoginOK = %x", resp)
	}
}

// One RESPONSE datagram carries at most 167 bytes, so the list stops at 23
// entries even with more clients to show.
func TestAccessList(t *testing.T) {
	s := NewMemoryStore(32)
	for i := 0; i < 30; i++ {
		s.AddClient(&Client{ID: core.MeshCoreID{byte(i + 1)}, Permissions: codec.PermACLAdmin})
	}
	s.AddClient(&Client{ID: core.MeshCoreID{0xEE}, Permissions: codec.PermACLGuest})

	resp, ok := AccessList(s, 9, []byte{0, 0}, func(c *Client) bool { return c.Permissions != 0 })
	if !ok || binary.LittleEndian.Uint32(resp) != 9 {
		t.Fatalf("AccessList = %x, %v", resp, ok)
	}
	if n := (len(resp) - 4) / 7; n != 23 || (len(resp)-4)%7 != 0 {
		t.Errorf("got %d bytes of entries, want 23 entries", len(resp)-4)
	}
	if resp[4] != 1 || resp[10] != codec.PermACLAdmin {
		t.Errorf("first entry = %x", resp[4:11])
	}

	if _, ok := AccessList(s, 9, []byte{1, 0}, func(*Client) bool { return true }); ok {
		t.Error("set reserved bytes should leave the request unanswered")
	}
	resp, _ = AccessList(s, 9, nil, func(c *Client) bool { return c.Permissions == 0 })
	if len(resp) != 4+7 || resp[4] != 0xEE {
		t.Errorf("filtered list = %x, want only the guest", resp)
	}
}
