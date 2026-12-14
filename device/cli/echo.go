package cli

import (
	"hash/fnv"
	"sync"
)

const echoGuardSlots = 16

// EchoGuard remembers the last CLI replies a node sent, so one coming back as a
// command can be refused. The node and the admin share one ECDH secret, so a
// listener can swap a reply's hash bytes and replay it to the node, and its
// timestamp passes the replay check. Ports firmware's ReplyEchoGuard (v1.19).
//
// Both methods take TXT_MSG content without padding: timestamp(4), type and
// attempt(1), then the text up to its NUL, as codec.BuildTxtMsgContent builds
// it. The zero value is ready to use.
type EchoGuard struct {
	mu     sync.Mutex
	hashes [echoGuardSlots]uint32
	next   int
}

// Note records a reply that is about to be sent.
func (g *EchoGuard) Note(content []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hashes[g.next] = echoHash(content)
	g.next = (g.next + 1) % echoGuardSlots
}

// Matches reports whether content is one of the recently noted replies.
func (g *EchoGuard) Matches(content []byte) bool {
	h := echoHash(content)
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.hashes {
		if s == h {
			return true
		}
	}
	return false
}

// echoHash is FNV-1a, never zero, since zero marks an empty slot.
func echoHash(b []byte) uint32 {
	h := fnv.New32a()
	h.Write(b)
	if s := h.Sum32(); s != 0 {
		return s
	}
	return 1
}
