package crypto

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"

	"github.com/kabili207/meshcore-go/core/codec"
)

// SignAdvert signs an ADVERT payload using Ed25519.
// The signed message is: pubKey(32) || timestamp(4 LE) || appDataBytes.
// appDataBytes should be the wire-format appdata (from BuildAdvertAppData), or nil.
func SignAdvert(privateKey ed25519.PrivateKey, pubKey [32]byte, timestamp uint32, appDataBytes []byte) ([64]byte, error) {
	var sig [64]byte

	msg := buildAdvertSignedMessage(pubKey, timestamp, appDataBytes)

	rawSig := ed25519.Sign(privateKey, msg)
	if len(rawSig) != 64 {
		return sig, fmt.Errorf("unexpected signature length: %d", len(rawSig))
	}
	copy(sig[:], rawSig)

	return sig, nil
}

// VerifyAdvert verifies the Ed25519 signature of a parsed ADVERT payload. It
// checks RawAppData when set, and otherwise app data rebuilt from AppData, which
// only matches adverts encoded the way this package encodes them.
func VerifyAdvert(advert *codec.AdvertPayload) bool {
	appDataBytes := advert.RawAppData
	if appDataBytes == nil {
		appDataBytes = codec.BuildAdvertAppData(advert.AppData)
	}
	return verifyAdvert(advert.PubKey, advert.Timestamp, advert.Signature, appDataBytes)
}

// VerifyAdvertPayload verifies the signature of a raw ADVERT payload without
// parsing its app data, so a validly signed advert that fails to parse still
// verifies, as in firmware.
func VerifyAdvertPayload(payload []byte) bool {
	if len(payload) < codec.AdvertMinSize {
		return false
	}
	var pubKey [32]byte
	var sig [64]byte
	copy(pubKey[:], payload[0:32])
	copy(sig[:], payload[36:100])
	return verifyAdvert(pubKey, binary.LittleEndian.Uint32(payload[32:36]), sig, payload[codec.AdvertMinSize:])
}

// verifyAdvert checks the signature over at most MaxAdvertDataSize bytes of app
// data, the most firmware signs or reads.
func verifyAdvert(pubKey [32]byte, timestamp uint32, sig [64]byte, appData []byte) bool {
	if len(appData) > codec.MaxAdvertDataSize {
		appData = appData[:codec.MaxAdvertDataSize]
	}
	msg := buildAdvertSignedMessage(pubKey, timestamp, appData)
	return ed25519.Verify(pubKey[:], msg, sig[:])
}

// buildAdvertSignedMessage constructs the message bytes that are signed in an ADVERT.
// Format: pubKey(32) || timestamp(4 LE) || appData(variable)
func buildAdvertSignedMessage(pubKey [32]byte, timestamp uint32, appDataBytes []byte) []byte {
	msg := make([]byte, 32+4+len(appDataBytes))
	copy(msg[0:32], pubKey[:])
	binary.LittleEndian.PutUint32(msg[32:36], timestamp)
	if len(appDataBytes) > 0 {
		copy(msg[36:], appDataBytes)
	}
	return msg
}
