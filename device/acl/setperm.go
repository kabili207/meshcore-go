package acl

import (
	"bytes"
	"encoding/hex"
	"strconv"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
)

// ParseSetPerm parses the arguments of the "setperm <pubkey-hex> <permissions>"
// CLI command as firmware does, keeping at most a full key's worth of hex. The
// key may be a prefix. On error it returns firmware's reply in errMsg.
func ParseSetPerm(args []string) (key []byte, perm uint8, errMsg string) {
	if len(args) < 2 {
		return nil, 0, "Err - bad params"
	}
	h := args[0]
	h = h[:min(len(h), 2*len(core.MeshCoreID{}))&^1]
	key, err := hex.DecodeString(h)
	if err != nil || len(key) == 0 {
		return nil, 0, "Err - bad pubkey"
	}
	p, err := strconv.ParseUint(args[1], 10, 8)
	if err != nil {
		return nil, 0, "Err - bad params"
	}
	return key, uint8(p), ""
}

// ApplyPermissions applies a parsed setperm to s, as firmware's
// ClientACL::applyPermissions does. The guest role removes the first client
// whose key starts with key. Any other role needs the full key, and adds the
// client or sets its permissions, clearing Shared. It reports false when no
// client matched, the key was partial, or the store was full.
func ApplyPermissions[E any, P Entry[E]](s StoreOf[P], key []byte, perms uint8) bool {
	var matched P
	s.ForEach(func(c P) bool {
		if bytes.HasPrefix(c.ACLClient().ID[:], key) {
			matched = c
			return false
		}
		return true
	})

	if perms&codec.PermACLRoleMask == codec.PermACLGuest {
		return matched != nil && s.RemoveClient(matched.ACLClient().ID) == nil
	}
	if len(key) < len(core.MeshCoreID{}) {
		return false
	}

	if matched == nil {
		matched = P(new(E))
		*matched.ACLClient() = Client{ID: core.MeshCoreID(key), OutPathLen: PathUnknown}
	}
	matched.ACLClient().Permissions = perms
	matched.ACLClient().Shared = false
	_, err := s.AddClient(matched)
	return err == nil
}
