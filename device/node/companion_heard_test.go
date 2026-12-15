package node

import (
	"context"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/transport"
)

func buildTextTo(t *testing.T, b *BaseNode, from *crypto.KeyPair, ts uint32, txtType uint8, msg string) *codec.Packet {
	t.Helper()
	id := clientID(from)
	var prefix []byte
	if txtType == codec.TxtTypeSigned {
		prefix = id[:4]
	}
	content := codec.BuildTxtMsgContent(ts, txtType, 0, msg, prefix)
	pub := b.PublicKey()
	secret, err := crypto.ComputeSharedSecret(from.PrivateKey, pub[:])
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		t.Fatal(err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	return &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeDirect,
		Payload: codec.BuildAddressedPayload(b.ID().Hash(), id.Hash(), mac, ciphertext),
	}
}

// Firmware's onPeerDataRecv sets lastmod on plain and signed text, and raises
// sync_since to a signed message's timestamp.
func TestCompanion_MessageUpdatesContact(t *testing.T) {
	comp, _ := newTestCompanion(t)
	peer, id := addPathPeer(t, comp.base)
	ct := comp.base.Contacts().GetByPubKey(id)
	recv := func(ts uint32, txtType uint8) {
		comp.base.processPacket(buildTextTo(t, comp.base, peer, ts, txtType, "hi"), transport.PacketSourceMQTT)
	}

	recv(100, codec.TxtTypeCLI)
	if ct.LastMod != 0 {
		t.Errorf("CLI reply set lastmod %d, want it untouched", ct.LastMod)
	}
	recv(100, codec.TxtTypePlain)
	if ct.LastMod == 0 || ct.SyncSince != 0 {
		t.Errorf("after plain text: lastmod %d sync_since %d, want lastmod set and sync_since 0", ct.LastMod, ct.SyncSince)
	}
	recv(500, codec.TxtTypeSigned)
	recv(400, codec.TxtTypeSigned)
	if ct.SyncSince != 500 {
		t.Errorf("sync_since = %d, want 500", ct.SyncSince)
	}
}

// Firmware's companion never advertises on its own at boot.
func TestCompanion_NoAdvertAtBoot(t *testing.T) {
	comp, ct := newTestCompanion(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := comp.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(sentOfType(ct, codec.PayloadTypeAdvert)); n != 0 {
		t.Errorf("sent %d adverts at boot, want none", n)
	}
}
