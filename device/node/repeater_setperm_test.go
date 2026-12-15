package node

import (
	"encoding/hex"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
)

// Firmware ClientACL::applyPermissions: a full key adds or updates a client, a
// guest role deletes one by key prefix.
func TestRepeaterSetPerm(t *testing.T) {
	n, _ := newTestRepeater(t, "admin", "")
	var id core.MeshCoreID
	for i := range id {
		id[i] = byte(0x80 + i)
	}
	full := hex.EncodeToString(id[:])
	prefix := full[:8]

	steps := []struct {
		cmd       string
		want      string
		wantPerms int // -1: client absent
	}{
		{"setperm " + prefix + " 3", "Err - invalid params", -1},
		{"setperm " + full + " 2", "OK", 2},
		{"setperm " + full + " 3", "OK", 3},
		{"setperm " + prefix + " 0", "OK", -1},
		{"setperm " + prefix + " 0", "Err - invalid params", -1},
		{"setperm zz 3", "Err - bad pubkey", -1},
		{"setperm " + full, "Err - bad params", -1},
	}
	for _, s := range steps {
		if got := n.cli.Execute(s.cmd); got != s.want {
			t.Errorf("%q = %q, want %q", s.cmd, got, s.want)
		}
		c := n.acl.GetClient(id)
		switch {
		case s.wantPerms < 0 && c != nil:
			t.Errorf("after %q client still present", s.cmd)
		case s.wantPerms >= 0 && (c == nil || c.Permissions != uint8(s.wantPerms)):
			t.Errorf("after %q client = %+v, want perms %d", s.cmd, c, s.wantPerms)
		case c != nil && c.Permissions&codec.PermACLRoleMask == codec.PermACLAdmin && c.OutPathLen != 0xFF:
			t.Errorf("new client path len = %d, want unknown", c.OutPathLen)
		}
		if peer := n.base.Contacts().GetByPubKey(id); (peer != nil) != (c != nil) {
			t.Errorf("after %q peer present = %v, want %v", s.cmd, peer != nil, c != nil)
		}
	}
}
