package observer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestGenerateToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	pubHex := strings.ToUpper(encodeHex(pub))
	token := GenerateToken(priv, pubHex, TokenConfig{
		Audience: "mqtt-us-v1.letsmesh.net",
		Client:   "meshcore-room-server",
	}, time.Hour)

	// Token must have 3 dot-separated parts
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 parts, got %d", len(parts))
	}

	// Header must be the static Ed25519/JWT header
	if parts[0] != jwtHeader {
		t.Errorf("header = %q, want %q", parts[0], jwtHeader)
	}

	// Decode and check payload claims
	payloadJSON, err := base64urlDecode(parts[1])
	if err != nil {
		t.Fatalf("decoding payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		t.Fatalf("unmarshalling payload: %v", err)
	}

	// Required claims: publicKey, iat, exp
	if pk, ok := claims["publicKey"].(string); !ok || pk != pubHex {
		t.Errorf("publicKey = %v, want %q", claims["publicKey"], pubHex)
	}
	if _, ok := claims["iat"].(float64); !ok {
		t.Fatal("iat claim missing or not a number")
	}

	if aud, ok := claims["aud"].(string); !ok || aud != "mqtt-us-v1.letsmesh.net" {
		t.Errorf("aud = %v, want %q", claims["aud"], "mqtt-us-v1.letsmesh.net")
	}
	if client, ok := claims["client"].(string); !ok || client != "meshcore-room-server" {
		t.Errorf("client = %v, want %q", claims["client"], "meshcore-room-server")
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		t.Fatal("exp claim missing or not a number")
	}
	// exp should be ~1 hour from now
	expTime := time.Unix(int64(exp), 0)
	diff := time.Until(expTime)
	if diff < 59*time.Minute || diff > 61*time.Minute {
		t.Errorf("exp is %v from now, want ~1 hour", diff)
	}

	// Signature must be hex-encoded (not base64url), uppercase like the
	// observer firmware and meshcoretomqtt send it.
	if parts[2] != strings.ToUpper(parts[2]) {
		t.Errorf("signature %q is not uppercase hex", parts[2])
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decoding hex signature: %v", err)
	}
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(sig), ed25519.SignatureSize)
	}

	// Verify Ed25519 signature over header.payload
	message := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, message, sig) {
		t.Error("Ed25519 signature verification failed")
	}
}

func TestMQTTUsername(t *testing.T) {
	got := MQTTUsername("aabbccdd")
	want := "v1_AABBCCDD"
	if got != want {
		t.Errorf("MQTTUsername = %q, want %q", got, want)
	}
}

func TestGenerateTokenMinimalClaims(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)

	token := GenerateToken(priv, "aabb", TokenConfig{}, time.Hour)

	parts := strings.Split(token, ".")
	payloadJSON, _ := base64urlDecode(parts[1])
	var claims map[string]any
	json.Unmarshal(payloadJSON, &claims)

	// publicKey, iat, and exp must always be present
	if pk, ok := claims["publicKey"].(string); !ok || pk != "AABB" {
		t.Errorf("publicKey = %v, want %q", claims["publicKey"], "AABB")
	}
	if _, ok := claims["iat"]; !ok {
		t.Error("iat must always be present")
	}
	if _, ok := claims["exp"]; !ok {
		t.Error("exp must always be present")
	}
	// No "aud" or "client" when empty
	if _, ok := claims["aud"]; ok {
		t.Error("aud should not be present when empty")
	}
	if _, ok := claims["client"]; ok {
		t.Error("client should not be present when empty")
	}
}

// base64urlDecode decodes base64url without padding.
func base64urlDecode(s string) ([]byte, error) {
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}

func encodeHex(b []byte) string {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return string(dst)
}
