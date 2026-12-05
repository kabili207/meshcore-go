package node

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/transport"
)

// befriend adds each companion to the other's contacts with no known route.
func befriend(t *testing.T, a, b *CompanionNode) {
	t.Helper()
	for _, pair := range [][2]*CompanionNode{{a, b}, {b, a}} {
		if _, err := pair[0].base.Contacts().AddContact(&contact.ContactInfo{
			ID: pair[1].ID(), Name: "peer", Type: codec.NodeTypeChat, OutPathLen: contact.PathUnknown,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// deliver feeds every packet src has sent since `from` into dst, and returns the
// new high-water mark.
func deliver(src *captureTransport, dst *CompanionNode, from int) int {
	sent := src.snapshot()
	for _, p := range sent[from:] {
		dst.base.processPacket(p.Clone(), transport.PacketSourceMQTT)
	}
	return len(sent)
}

// The recipient ACKs a plain message with a hash keyed by the sender's public
// key (firmware BaseChatMesh::onPeerDataRecv), so the sender must expect that
// hash for its ACK callback to fire.
func TestSendText_ACKFromRecipientResolves(t *testing.T) {
	alice, aliceCap := newTestCompanion(t)
	bob, bobCap := newTestCompanion(t)
	befriend(t, alice, bob)

	var acked atomic.Bool
	if err := alice.SendText(context.Background(), bob.ID(), "hi bob", WithOnACK(func() { acked.Store(true) })); err != nil {
		t.Fatal(err)
	}
	deliver(aliceCap, bob, 0)
	if n := len(bobCap.snapshot()); n == 0 {
		t.Fatal("bob sent nothing back")
	}
	deliver(bobCap, alice, 0)

	if !acked.Load() {
		t.Error("alice's ACK callback did not fire for bob's ACK")
	}
}
