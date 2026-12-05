package observer

import (
	"encoding/hex"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

const testPubKeyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

func newTestPublisher(t *testing.T) *Publisher {
	t.Helper()
	return New(PublisherConfig{PublicKeyHex: testPubKeyHex})
}

// advertPacket builds an ADVERT flood packet whose payload begins with pubKeyHex.
func advertPacket(t *testing.T, pubKeyHex string) *codec.Packet {
	t.Helper()
	key, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		t.Fatalf("bad key hex: %v", err)
	}
	payload := make([]byte, 100) // AdvertMinSize; only the first 32 bytes matter here
	copy(payload, key)
	return &codec.Packet{
		Header:  (codec.PayloadTypeAdvert << codec.PHTypeShift) | codec.RouteTypeFlood,
		Payload: payload,
	}
}

func floodTextPacket() *codec.Packet {
	return &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeFlood,
		Payload: []byte{0x01, 0x02, 0x03},
	}
}

func TestClassify(t *testing.T) {
	p := newTestPublisher(t)
	otherKey := "aa" + testPubKeyHex[2:] // differs in first byte

	tests := []struct {
		name        string
		pkt         *codec.Packet
		src         transport.PacketSource
		wantDir     string
		wantPublish bool
	}{
		{"received flood", floodTextPacket(), transport.PacketSourceMQTT, "rx", true},
		{"received advert (someone else's)", advertPacket(t, otherKey), transport.PacketSourceMQTT, "rx", true},
		{"our own self-advert TX", advertPacket(t, testPubKeyHex), transport.PacketSourceLocal, "tx", true},
		{"forwarded flood TX (dropped)", floodTextPacket(), transport.PacketSourceLocal, "", false},
		{"relayed other advert TX (dropped)", advertPacket(t, otherKey), transport.PacketSourceLocal, "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, publish := p.classify(tc.pkt, tc.src)
			if publish != tc.wantPublish || dir != tc.wantDir {
				t.Errorf("classify() = (%q, %v), want (%q, %v)", dir, publish, tc.wantDir, tc.wantPublish)
			}
		})
	}
}

func TestIsSelfAdvert_ShortPayload(t *testing.T) {
	p := newTestPublisher(t)
	// ADVERT type but payload too short to hold a pubkey must not match.
	pkt := &codec.Packet{
		Header:  (codec.PayloadTypeAdvert << codec.PHTypeShift) | codec.RouteTypeFlood,
		Payload: []byte{0x01, 0x02},
	}
	if p.isSelfAdvert(pkt) {
		t.Error("short advert payload should not be treated as self-advert")
	}
}

func TestPubKeyDecodedAtConstruction(t *testing.T) {
	p := newTestPublisher(t)
	want, _ := hex.DecodeString(testPubKeyHex)
	if hex.EncodeToString(p.pubKey[:]) != hex.EncodeToString(want) {
		t.Errorf("pubKey = %x, want %x", p.pubKey, want)
	}
}
