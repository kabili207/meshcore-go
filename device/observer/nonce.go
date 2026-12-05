package observer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

// meshomaticDomainTag is prepended to the nonce before signing. The broker
// validates the signature over (tag + nonce); a wrong tag silently fails auth.
var meshomaticDomainTag = []byte("meshomatic-mqtt-v1\x00")

// GenerateMeshomaticPassword builds the MQTT password for MeshOMatic's
// nonce-based auth. Format:
//
//	nonce_auth:v1:<nonce_hex>:<sig_hex>
//
// The 24-byte nonce is BE uint64(epoch seconds) || 16 random bytes. The
// broker validates the timestamp within ±120s and replay-caches the full
// nonce, so each connect needs a fresh password.
func GenerateMeshomaticPassword(privateKey ed25519.PrivateKey) (string, error) {
	nonce := make([]byte, 24)
	binary.BigEndian.PutUint64(nonce[0:8], uint64(time.Now().Unix()))
	if _, err := rand.Read(nonce[8:]); err != nil {
		return "", fmt.Errorf("nonce random bytes: %w", err)
	}

	msg := append(append([]byte{}, meshomaticDomainTag...), nonce...)
	sig := ed25519.Sign(privateKey, msg)

	return "nonce_auth:v1:" + hex.EncodeToString(nonce) + ":" + hex.EncodeToString(sig), nil
}
