package node

import (
	"crypto/ed25519"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/room"
	"github.com/kabili207/meshcore-go/transport"
)

// floodVia turns pkt into a flood that took one hop with 2-byte path hashes.
func floodVia(pkt *codec.Packet) *codec.Packet {
	pkt.Header = pkt.Header&^codec.PHRouteMask | codec.RouteTypeFlood
	pkt.PathLen = codec.PathInfo{HashSize: 2, HopCount: 1}.ToWireByte()
	pkt.PathHashSize = 2
	pkt.Path = []byte{0xAB, 0xCD}
	return pkt
}

// buildRoomText builds an addressed TXT_MSG from client to the room.
func buildRoomText(t *testing.T, n *RoomNode, client *crypto.KeyPair, ts uint32, txtType uint8, msg string) *codec.Packet {
	t.Helper()
	id := clientID(client)
	content := codec.BuildTxtMsgContent(ts, txtType, 0, msg, id[:4])
	roomPub := n.base.PublicKey()
	secret, err := crypto.ComputeSharedSecret(client.PrivateKey, roomPub[:])
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		t.Fatal(err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(n.base.ID().Hash(), id.Hash(), mac, ciphertext)
	return &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeDirect,
		Payload: payload,
	}
}

func sentOfType(ct *captureTransport, payloadType uint8) []*codec.Packet {
	var out []*codec.Packet
	for _, p := range ct.snapshot() {
		if p.PayloadType() == payloadType {
			out = append(out, p)
		}
	}
	return out
}

func newTextTestRoom(t *testing.T, perms uint8) (*RoomNode, *crypto.KeyPair, *captureTransport, room.PostStore) {
	t.Helper()
	kp, _ := crypto.GenerateKeyPair()
	client, _ := crypto.GenerateKeyPair()
	clients := room.NewMemoryClientStore(20)
	if _, err := clients.AddClient(&room.ClientInfo{Client: acl.Client{
		ID: clientID(client), Permissions: perms, OutPathLen: acl.PathUnknown,
	}}); err != nil {
		t.Fatal(err)
	}
	posts := room.NewMemoryPostStore(100)
	priv := ed25519.PrivateKey(kp.PrivateKey)
	n, err := NewRoom(RoomConfig{
		PrivateKey: priv,
		Contacts:   contact.NewManager(priv, contact.ManagerConfig{MaxContacts: 64}),
		Room: room.ServerConfig{
			AdminPassword: "adminpw",
			Clients:       clients,
			Posts:         posts,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)
	return n, client, ct, posts
}

// Firmware's room ACKs a flooded post with a flooded 4-byte ACK that uses the
// post's path hash size, not with a PATH return.
func TestRoomPost_FloodedAck(t *testing.T) {
	n, client, ct, _ := newTextTestRoom(t, codec.PermACLReadWrite)
	n.base.processPacket(floodVia(buildRoomText(t, n, client, 200, codec.TxtTypePlain, "hi")), transport.PacketSourceMQTT)

	if paths := sentOfType(ct, codec.PayloadTypePath); len(paths) != 0 {
		t.Errorf("sent %d PATH packets, want none", len(paths))
	}
	acks := sentOfType(ct, codec.PayloadTypeAck)
	if len(acks) != 1 {
		t.Fatalf("sent %d ACKs, want 1", len(acks))
	}
	ack := acks[0]
	if !ack.IsFlood() || ack.PathHashSize != 2 || len(ack.Payload) != 4 {
		t.Errorf("ACK flood=%v hash size=%d len=%d, want a flooded 4-byte ACK with 2-byte hashes",
			ack.IsFlood(), ack.PathHashSize, len(ack.Payload))
	}
	content := codec.BuildTxtMsgContent(200, codec.TxtTypePlain, 0, "hi", nil)
	id := clientID(client)
	if got, want := codec.BuildAckPayload(crypto.ComputeAckHash(content, id[:])), ack.Payload; string(got) != string(want) {
		t.Errorf("ACK = %x, want %x", want, got)
	}
}

// A retry is ACKed but not posted twice, an older timestamp gets nothing, and
// a guest's post is neither stored nor ACKed.
func TestRoomPost_RetryReplayGuest(t *testing.T) {
	n, client, ct, posts := newTextTestRoom(t, codec.PermACLReadWrite)
	for _, ts := range []uint32{200, 200, 100} {
		n.base.processPacket(buildRoomText(t, n, client, ts, codec.TxtTypePlain, "hi"), transport.PacketSourceMQTT)
	}
	if got := len(sentOfType(ct, codec.PayloadTypeAck)); got != 2 {
		t.Errorf("sent %d ACKs, want 2 (post and retry)", got)
	}
	if got := posts.Count(); got != 1 {
		t.Errorf("stored %d posts, want 1", got)
	}

	n, client, ct, posts = newTextTestRoom(t, codec.PermACLGuest)
	n.base.processPacket(buildRoomText(t, n, client, 200, codec.TxtTypePlain, "hi"), transport.PacketSourceMQTT)
	if got := len(sentOfType(ct, codec.PayloadTypeAck)); got != 0 || posts.Count() != 0 {
		t.Errorf("guest post: %d ACKs, %d posts, want none", got, posts.Count())
	}
}

// Firmware's room accepts only plain and CLI text, so signed text gets no ACK,
// post or reply, even from an admin.
func TestRoomPost_SignedIgnored(t *testing.T) {
	n, client, ct, posts := newTextTestRoom(t, codec.PermACLAdmin)
	n.base.processPacket(buildRoomText(t, n, client, 200, codec.TxtTypeSigned, "ver"), transport.PacketSourceMQTT)
	if len(ct.snapshot()) != 0 || posts.Count() != 0 {
		t.Errorf("signed text: sent %d packets, stored %d posts, want none", len(ct.snapshot()), posts.Count())
	}
}

// A CLI reply to a flooded command is a flooded TXT_MSG with the command's
// path hash size, not a PATH return, on both roles.
func TestCLIReply_FloodedCommand(t *testing.T) {
	check := func(t *testing.T, ct *captureTransport) {
		t.Helper()
		if paths := sentOfType(ct, codec.PayloadTypePath); len(paths) != 0 {
			t.Errorf("sent %d PATH packets, want none", len(paths))
		}
		txts := sentOfType(ct, codec.PayloadTypeTxtMsg)
		if len(txts) != 1 || !txts[0].IsFlood() || txts[0].PathHashSize != 2 {
			t.Fatalf("sent %d TXT_MSGs, want one flooded with 2-byte hashes", len(txts))
		}
	}

	t.Run("room", func(t *testing.T) {
		n, client, ct, _ := newTextTestRoom(t, codec.PermACLAdmin)
		n.base.processPacket(floodVia(buildRoomText(t, n, client, 200, codec.TxtTypeCLI, "ver")), transport.PacketSourceMQTT)
		check(t, ct)
	})
	t.Run("repeater", func(t *testing.T) {
		n, ct := newTestRepeater(t, "adminpw", "guestpw")
		client, _ := crypto.GenerateKeyPair()
		loginAdmin(t, n, client)
		before := len(ct.snapshot())
		n.base.processPacket(floodVia(buildRepeaterCLI(t, n, client, "ver")), transport.PacketSourceMQTT)
		ct.mu.Lock()
		ct.sent = ct.sent[before:]
		ct.mu.Unlock()
		check(t, ct)
	})
}
