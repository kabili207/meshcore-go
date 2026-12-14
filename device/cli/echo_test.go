package cli

import (
	"fmt"
	"testing"
)

func TestEchoGuard(t *testing.T) {
	var g EchoGuard
	first := []byte("reply 0")
	if g.Matches(first) {
		t.Fatal("empty guard matched")
	}
	g.Note(first)
	if !g.Matches(first) {
		t.Fatal("noted reply did not match")
	}
	if g.Matches([]byte("reply 1")) {
		t.Fatal("un-noted reply matched")
	}

	// It keeps the last 16 replies, so the 17th pushes out the first.
	for i := 1; i < echoGuardSlots; i++ {
		g.Note([]byte(fmt.Sprintf("reply %d", i)))
	}
	if !g.Matches(first) {
		t.Error("first reply forgotten before the guard was full")
	}
	g.Note([]byte("one more"))
	if g.Matches(first) {
		t.Error("oldest reply still matched after 17 notes")
	}
}
