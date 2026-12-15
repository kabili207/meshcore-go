package node

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/ack"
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

// lastTxtMsg decrypts the last TXT_MSG alice sent to bob.
func lastTxtMsg(t *testing.T, ct *captureTransport, alice, bob *CompanionNode) (*codec.Packet, []byte) {
	t.Helper()
	pkt := lastOfType(t, ct.snapshot(), codec.PayloadTypeTxtMsg)
	secret, err := bob.base.Contacts().GetSharedSecret(alice.ID())
	if err != nil {
		t.Fatal(err)
	}
	addr, err := codec.ParseAddressedPayload(pkt.Payload)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := crypto.DecryptAddressedWithSecret(codec.PrependMAC(addr.MAC, addr.Ciphertext), secret)
	if err != nil {
		t.Fatal(err)
	}
	return pkt, plain
}

func TestSendMessage_ACKAndTimestamp(t *testing.T) {
	for _, attempt := range []uint8{0, 2, 5} {
		t.Run(fmt.Sprintf("attempt %d", attempt), func(t *testing.T) {
			alice, aliceCap := newTestCompanion(t)
			bob, bobCap := newTestCompanion(t)
			befriend(t, alice, bob)

			var acked atomic.Bool
			res, err := alice.SendMessage(bob.ID(), "hello", MessageOptions{
				Timestamp: 1700000000,
				Attempt:   attempt,
				OnACK:     func() { acked.Store(true) },
			})
			if err != nil {
				t.Fatal(err)
			}
			if !res.Flood {
				t.Error("Flood = false with no known path")
			}

			_, plain := lastTxtMsg(t, aliceCap, alice, bob)
			content, err := codec.ParseTxtMsgContent(plain)
			if err != nil {
				t.Fatal(err)
			}
			if content.Timestamp != 1700000000 {
				t.Errorf("timestamp = %d, want the caller's 1700000000", content.Timestamp)
			}
			if content.Attempt != attempt&3 {
				t.Errorf("attempt bits = %d, want %d", content.Attempt, attempt&3)
			}
			// Firmware's composeMsgPacket: the full attempt follows the text's NUL
			// once it no longer fits in 2 bits.
			if attempt > 3 {
				tail := plain[5+len("hello"):]
				if len(tail) < 2 || tail[0] != 0 || tail[1] != attempt {
					t.Errorf("tail = %x, want 00 %02x", tail, attempt)
				}
			}
			if want := crypto.ComputeAckHash(append(plain[:5:5], "hello"...), alice.ID().Bytes()); res.ExpectedACK != want {
				t.Errorf("ExpectedACK = %08x, want %08x", res.ExpectedACK, want)
			}

			deliver(aliceCap, bob, 0)
			deliver(bobCap, alice, 0)
			if !acked.Load() {
				t.Error("OnACK did not fire for bob's ACK")
			}
		})
	}
}

func TestSendMessage_CLI(t *testing.T) {
	alice, aliceCap := newTestCompanion(t)
	bob, _ := newTestCompanion(t)
	befriend(t, alice, bob)

	res, err := alice.SendMessage(bob.ID(), "get name", MessageOptions{
		TxtType:   codec.TxtTypeCLI,
		Timestamp: 1, // ignored: CLI uses a unique node timestamp
		OnACK:     func() {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExpectedACK != 0 {
		t.Errorf("ExpectedACK = %08x, want 0 for CLI", res.ExpectedACK)
	}
	if n := alice.ackTracker.PendingCount(); n != 0 {
		t.Errorf("%d ACKs tracked for a CLI message, want 0", n)
	}
	_, plain := lastTxtMsg(t, aliceCap, alice, bob)
	content, err := codec.ParseTxtMsgContent(plain)
	if err != nil {
		t.Fatal(err)
	}
	if content.Timestamp == 1 || content.TxtType != codec.TxtTypeCLI {
		t.Errorf("got ts %d type %d, want a node timestamp and CLI type", content.Timestamp, content.TxtType)
	}
}

// Firmware calcFloodTimeoutMillisFor and calcDirectTimeoutMillisFor.
func TestSendMessage_EstTimeout(t *testing.T) {
	alice, aliceCap := newTestCompanion(t)
	bob, _ := newTestCompanion(t)
	befriend(t, alice, bob)
	airtime := func() int64 {
		pkt := lastOfType(t, aliceCap.snapshot(), codec.PayloadTypeTxtMsg)
		return alice.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds()
	}

	res, err := alice.SendMessage(bob.ID(), "flooded", MessageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Duration(500+16*airtime()) * time.Millisecond; res.EstTimeout != want {
		t.Errorf("flood timeout = %v, want %v", res.EstTimeout, want)
	}

	setRoute(t, alice.base, bob.ID(), []byte{0x11, 0x22})
	res, err = alice.SendMessage(bob.ID(), "direct", MessageOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Flood {
		t.Error("Flood = true with a known path")
	}
	if want := time.Duration(500+(6*airtime()+250)*3) * time.Millisecond; res.EstTimeout != want {
		t.Errorf("direct timeout = %v, want %v (2 hops)", res.EstTimeout, want)
	}
}

func TestSendMessage_Rejects(t *testing.T) {
	alice, _ := newTestCompanion(t)
	bob, _ := newTestCompanion(t)
	befriend(t, alice, bob)

	max := strings.Repeat("x", codec.MaxTextLen)
	tests := []struct {
		name string
		text string
		opts MessageOptions
		ok   bool
	}{
		{"max length", max, MessageOptions{}, true},
		{"over max", max + "x", MessageOptions{}, false},
		{"tail needs room", max[2:] + "x", MessageOptions{Attempt: 4}, false},
		{"tail fits", max[2:], MessageOptions{Attempt: 4}, true},
		{"signed type", "hi", MessageOptions{TxtType: codec.TxtTypeSigned}, false},
	}
	for _, tc := range tests {
		_, err := alice.SendMessage(bob.ID(), tc.text, tc.opts)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// Firmware's companion confirms an ACK however late it arrives, so a send with
// no OnTimeout must outlive the tracker's ACKTimeout.
func TestSendMessage_LateACK(t *testing.T) {
	alice, aliceCap := newTestCompanion(t)
	bob, bobCap := newTestCompanion(t)
	befriend(t, alice, bob)
	alice.ackTracker = ack.NewTracker(ack.TrackerConfig{ACKTimeout: time.Millisecond})
	alice.base.ack = alice.ackTracker
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go alice.ackTracker.Start(ctx)

	var acked atomic.Bool
	if _, err := alice.SendMessage(bob.ID(), "hello", MessageOptions{OnACK: func() { acked.Store(true) }}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // past one timeout check
	deliver(aliceCap, bob, 0)
	deliver(bobCap, alice, 0)
	if !acked.Load() {
		t.Error("a late ACK did not confirm the message")
	}
}
