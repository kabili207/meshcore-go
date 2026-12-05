package acl

import (
	"encoding/hex"
	"strconv"

	"github.com/kabili207/meshcore-go/core"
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
