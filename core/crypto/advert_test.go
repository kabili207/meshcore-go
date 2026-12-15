package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
)

func TestSignVerifyAdvert(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	lat := 37.7749
	lon := -122.4194
	appData := &codec.AdvertAppData{
		NodeType: codec.NodeTypeChat,
		Name:     "TestNode",
		Lat:      &lat,
		Lon:      &lon,
	}
	appDataBytes := codec.BuildAdvertAppData(appData)

	// Sign
	sig, err := SignAdvert(kp.PrivateKey, pubKey, timestamp, appDataBytes)
	if err != nil {
		t.Fatalf("SignAdvert() error = %v", err)
	}

	// Build a full advert payload and parse it
	payload := codec.BuildAdvertPayload(pubKey, timestamp, sig, appData)
	parsed, err := codec.ParseAdvertPayload(payload)
	if err != nil {
		t.Fatalf("ParseAdvertPayload() error = %v", err)
	}

	// Verify
	if !VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = false, want true")
	}
}

// TestSignVerifyAdvert_LongNameCapped checks that a name long enough to overflow
// the 32-byte app data cap still round-trips: the cap is applied consistently to
// the signed bytes and the wire payload, so verification succeeds. This is what
// keeps a Go advert verifiable by firmware, which truncates to MAX_ADVERT_DATA_SIZE.
func TestSignVerifyAdvert_LongNameCapped(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	appData := &codec.AdvertAppData{
		NodeType: codec.NodeTypeChat,
		Name:     "this-node-name-is-far-too-long-to-fit-in-the-advert-appdata",
	}
	appDataBytes := codec.BuildAdvertAppData(appData)
	if len(appDataBytes) != codec.MaxAdvertAppDataSize {
		t.Fatalf("expected app data capped to %d, got %d", codec.MaxAdvertAppDataSize, len(appDataBytes))
	}

	sig, err := SignAdvert(kp.PrivateKey, pubKey, timestamp, appDataBytes)
	if err != nil {
		t.Fatalf("SignAdvert() error = %v", err)
	}

	payload := codec.BuildAdvertPayload(pubKey, timestamp, sig, appData)
	parsed, err := codec.ParseAdvertPayload(payload)
	if err != nil {
		t.Fatalf("ParseAdvertPayload() error = %v", err)
	}

	if !VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = false for capped long-name advert, want true")
	}
}

func TestSignVerifyAdvertMinimal(t *testing.T) {
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	// No appdata
	sig, err := SignAdvert(kp.PrivateKey, pubKey, timestamp, nil)
	if err != nil {
		t.Fatalf("SignAdvert() error = %v", err)
	}

	payload := codec.BuildAdvertPayload(pubKey, timestamp, sig, nil)
	parsed, err := codec.ParseAdvertPayload(payload)
	if err != nil {
		t.Fatalf("ParseAdvertPayload() error = %v", err)
	}

	if !VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = false for minimal advert, want true")
	}
}

func TestVerifyAdvertBadSignature(t *testing.T) {
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	sig, _ := SignAdvert(kp.PrivateKey, pubKey, timestamp, nil)

	// Corrupt the signature
	sig[0] ^= 0xFF

	payload := codec.BuildAdvertPayload(pubKey, timestamp, sig, nil)
	parsed, err := codec.ParseAdvertPayload(payload)
	if err != nil {
		t.Fatalf("ParseAdvertPayload() error = %v", err)
	}

	if VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = true for corrupted signature, want false")
	}
}

func TestVerifyAdvertWrongKey(t *testing.T) {
	kpSigner, _ := GenerateKeyPair()
	kpOther, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kpSigner.PublicKey)
	timestamp := uint32(1704067200)

	sig, _ := SignAdvert(kpSigner.PrivateKey, pubKey, timestamp, nil)

	// Replace the pubkey in the payload with a different key
	var otherPubKey [32]byte
	copy(otherPubKey[:], kpOther.PublicKey)

	payload := codec.BuildAdvertPayload(otherPubKey, timestamp, sig, nil)
	parsed, _ := codec.ParseAdvertPayload(payload)

	if VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = true for wrong key, want false")
	}
}

func TestVerifyAdvertTamperedTimestamp(t *testing.T) {
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)

	sig, _ := SignAdvert(kp.PrivateKey, pubKey, 1704067200, nil)

	// Build with different timestamp
	payload := codec.BuildAdvertPayload(pubKey, 9999999, sig, nil)
	parsed, _ := codec.ParseAdvertPayload(payload)

	if VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = true for tampered timestamp, want false")
	}
}

func TestVerifyAdvertTamperedAppData(t *testing.T) {
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	originalAppData := &codec.AdvertAppData{
		NodeType: codec.NodeTypeChat,
		Name:     "Original",
	}
	appDataBytes := codec.BuildAdvertAppData(originalAppData)

	sig, _ := SignAdvert(kp.PrivateKey, pubKey, timestamp, appDataBytes)

	// Build with different appdata
	tamperedAppData := &codec.AdvertAppData{
		NodeType: codec.NodeTypeChat,
		Name:     "Tampered",
	}

	payload := codec.BuildAdvertPayload(pubKey, timestamp, sig, tamperedAppData)
	parsed, _ := codec.ParseAdvertPayload(payload)

	if VerifyAdvert(parsed) {
		t.Error("VerifyAdvert() = true for tampered appdata, want false")
	}
}

func TestSignAdvertDeterministic(t *testing.T) {
	// Ed25519 signing is deterministic
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)

	sig1, _ := SignAdvert(kp.PrivateKey, pubKey, 1704067200, nil)
	sig2, _ := SignAdvert(kp.PrivateKey, pubKey, 1704067200, nil)

	if sig1 != sig2 {
		t.Error("Ed25519 signatures should be deterministic")
	}
}

func TestSignAdvertMatchesStdLib(t *testing.T) {
	// Verify our signing matches standard ed25519.Sign
	kp, _ := GenerateKeyPair()

	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	timestamp := uint32(1704067200)

	sig, _ := SignAdvert(kp.PrivateKey, pubKey, timestamp, nil)

	// Manually construct the message and verify with stdlib
	msg := buildAdvertSignedMessage(pubKey, timestamp, nil)
	if !ed25519.Verify(kp.PublicKey, msg, sig[:]) {
		t.Error("signature does not verify with stdlib ed25519.Verify")
	}
}

// Firmware signs and checks the app data bytes as sent, at most 32 of them.
// Rebuilding them from parsed fields fails for names this package would encode
// differently, and for app data that doesn't parse at all.
func TestVerifyAdvert_RawAppData(t *testing.T) {
	kp, _ := GenerateKeyPair()
	var pubKey [32]byte
	copy(pubKey[:], kp.PublicKey)
	ts := uint32(1704067200)
	named := byte(codec.NodeTypeChat) | codec.FlagHasName

	for name, tc := range map[string]struct {
		appData []byte
		signed  int // how many app data bytes the sender signed
		parses  bool
	}{
		"latin-1 name":       {append([]byte{named}, "Caf\xe9"...), 5, true},
		"name with a NUL":    {append([]byte{named}, "ab\x00cd"...), 6, true},
		"over 32 bytes":      {append([]byte{named}, bytes.Repeat([]byte("n"), 39)...), 32, true},
		"location cut short": {[]byte{byte(codec.NodeTypeChat) | codec.FlagHasLocation, 1, 2, 3}, 4, false},
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := SignAdvert(kp.PrivateKey, pubKey, ts, tc.appData[:tc.signed])
			if err != nil {
				t.Fatal(err)
			}
			payload := binary.LittleEndian.AppendUint32(append([]byte{}, pubKey[:]...), ts)
			payload = append(append(payload, sig[:]...), tc.appData...)

			if !VerifyAdvertPayload(payload) {
				t.Error("VerifyAdvertPayload = false, want true")
			}
			parsed, err := codec.ParseAdvertPayload(payload)
			if (err == nil) != tc.parses {
				t.Fatalf("parse error = %v, want parses = %v", err, tc.parses)
			}
			if tc.parses && !VerifyAdvert(parsed) {
				t.Error("VerifyAdvert = false, want true")
			}

			payload[len(payload)-1] ^= 0x01
			if tc.signed == len(tc.appData) && VerifyAdvertPayload(payload) {
				t.Error("tampered app data still verifies")
			}
		})
	}
}
