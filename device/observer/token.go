package observer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

const (
	// jwtHeader is the static base64url-encoded header matching meshcore-decoder.
	// Decoded: {"alg":"Ed25519","typ":"JWT"}
	jwtHeader = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiSldUIn0"

	// defaultTokenTTL is the default token lifetime (1 hour).
	defaultTokenTTL = 1 * time.Hour
)

// TokenConfig holds the claims included in generated JWT tokens.
type TokenConfig struct {
	Audience string // JWT "aud" claim (broker hostname)
	Client   string // JWT "client" claim (client version)
}

// GenerateToken creates an Ed25519-signed JWT for MQTT authentication.
// The token format matches meshcore-decoder: Ed25519 algorithm name in header,
// publicKey+iat required claims, and hex-encoded signature (not base64url).
func GenerateToken(privateKey ed25519.PrivateKey, pubKeyHex string, cfg TokenConfig, ttl time.Duration) string {
	if ttl == 0 {
		ttl = defaultTokenTTL
	}

	now := time.Now()

	// Build payload claims — publicKey and iat are required by meshcore-decoder
	claims := map[string]any{
		"publicKey": strings.ToUpper(pubKeyHex),
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
	}
	if cfg.Audience != "" {
		claims["aud"] = cfg.Audience
	}
	if cfg.Client != "" {
		claims["client"] = cfg.Client
	}

	payloadJSON, _ := json.Marshal(claims)
	payloadB64 := base64urlEncode(payloadJSON)

	// Sign: Ed25519(header.payload)
	message := jwtHeader + "." + payloadB64
	sig := ed25519.Sign(privateKey, []byte(message))

	// meshcore-decoder uses hex-encoded signatures, not base64url
	return message + "." + strings.ToUpper(hex.EncodeToString(sig))
}

// MQTTUsername returns the MQTT username for token-based auth.
func MQTTUsername(pubKeyHex string) string {
	return "v1_" + strings.ToUpper(pubKeyHex)
}

// base64urlEncode encodes data using base64url without padding.
func base64urlEncode(data []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(data), "=")
}
