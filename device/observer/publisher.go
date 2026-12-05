// Package observer publishes a node's receptions and status to an external
// MQTT broker in the observer JSON format, so the node appears alongside
// hardware repeaters on dashboards such as CoreScope and meshcore-hub. The
// format is documented in docs/OBSERVER_MQTT.md.
//
// A Publisher is not a transport. Feed it from Router.SetPacketMonitor.
package observer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/dedupe"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/transport"
)

const (
	defaultStatusInterval = 5 * time.Minute
	defaultTopicPrefix    = "meshcore"
	defaultClientVersion  = "meshcore-go"
	defaultModel          = "meshcore-go"
	connectTimeout        = 30 * time.Second
	publishTimeout        = 10 * time.Second

	// timestampLayout is UTC with an explicit offset. CoreScope flags an
	// observer for clock skew when a timestamp without one is off by minutes.
	timestampLayout = "2006-01-02T15:04:05.000000-07:00"
)

// AuthConfig configures MQTT authentication for the observer publisher.
type AuthConfig struct {
	Method   string // "token" for JWT auth, "" or "password" for static credentials
	Audience string // broker hostname for JWT "aud" claim
}

// PublisherConfig configures the observer Publisher.
type PublisherConfig struct {
	Broker         string
	Username       string
	Password       string
	UseTLS         bool
	ClientID       string
	TopicPrefix    string
	IATA           string // 3-character location code; validated by the caller
	PublicKeyHex   string // server's 64-char hex pubkey
	StatusInterval time.Duration

	// Authentication
	Auth       AuthConfig
	PrivateKey ed25519.PrivateKey // required for token auth

	// Name is the node name, reported as "origin".
	Name string
	// Model is reported in status. Default: "meshcore-go".
	Model string
	// FirmwareVersion is the MeshCore firmware version reported in status.
	// Default: cli.FirmwareVersion, matching the "ver" CLI reply.
	FirmwareVersion string
	// ClientVersion identifies this software in status and in the JWT
	// "client" claim. Default: "meshcore-go".
	ClientVersion string
	// Repeat, if set, reports whether the node forwards packets. Nil reports
	// "off".
	Repeat func() bool
	// Stats, if set, supplies the status message's counters. Nil leaves them
	// out.
	Stats func() Stats

	// Logger falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// Stats are the counters a radio-less node can report in status.
type Stats struct {
	UptimeSecs      uint32
	PacketsSent     uint32
	PacketsReceived uint32
}

// Publisher connects to an MQTT broker and publishes status and packet
// messages in the observer JSON format.
type Publisher struct {
	cfg    PublisherConfig
	log    *slog.Logger
	client paho.Client
	now    func() time.Time

	statusTopic  string
	packetsTopic string

	// pubKey is our 32-byte public key, used to recognize our own self-adverts
	// among outbound (PacketSourceLocal) packets. Zero if PublicKeyHex was not
	// valid 64-char hex.
	pubKey [32]byte

	mu        sync.Mutex
	connected bool
}

// New creates a Publisher. Call Start to connect and begin publishing.
func New(cfg PublisherConfig) *Publisher {
	if cfg.TopicPrefix == "" {
		cfg.TopicPrefix = defaultTopicPrefix
	}
	cfg.IATA = strings.ToUpper(cfg.IATA)
	if cfg.StatusInterval == 0 {
		cfg.StatusInterval = defaultStatusInterval
	}
	if cfg.FirmwareVersion == "" {
		cfg.FirmwareVersion = cli.FirmwareVersion
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = defaultClientVersion
	}
	if cfg.Model == "" {
		cfg.Model = defaultModel
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	pubkey := strings.ToUpper(cfg.PublicKeyHex)
	base := fmt.Sprintf("%s/%s/%s", cfg.TopicPrefix, cfg.IATA, pubkey)

	p := &Publisher{
		cfg:          cfg,
		log:          logger.WithGroup("observer"),
		now:          time.Now,
		statusTopic:  base + "/status",
		packetsTopic: base + "/packets",
	}
	if raw, err := hex.DecodeString(cfg.PublicKeyHex); err == nil && len(raw) == 32 {
		copy(p.pubKey[:], raw)
	}
	return p
}

// Start connects to the MQTT broker and publishes an initial online status.
// Call Run in a goroutine to begin the periodic status loop.
func (p *Publisher) Start(ctx context.Context) error {
	if err := p.connect(ctx); err != nil {
		return err
	}

	p.publishStatus()
	return nil
}

// Run publishes periodic status messages until ctx is cancelled, then
// disconnects. Blocks until ctx is done. Typically called as: go obs.Run(ctx)
func (p *Publisher) Run(ctx context.Context) {
	ticker := time.NewTicker(p.cfg.StatusInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			p.Stop()
			return
		case <-ticker.C:
			p.publishStatus()
		}
	}
}

// Stop disconnects from the broker gracefully.
func (p *Publisher) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.connected {
		p.client.Disconnect(250)
		p.connected = false
	}
}

// OnPacket publishes a packet message. Safe to call from any goroutine.
//
// Received packets are published as direction "rx". Packets we transmitted
// (PacketSourceLocal) are only published if they are our own self-advert, as
// direction "tx", matching the observer firmware's default (mqtt_rx on,
// mqtt_tx = self-adverts only).
func (p *Publisher) OnPacket(pkt *codec.Packet, src transport.PacketSource) {
	direction, publish := p.classify(pkt, src)
	if !publish {
		return
	}

	p.mu.Lock()
	ok := p.connected
	p.mu.Unlock()
	if !ok {
		return
	}

	data, err := marshal(p.buildPacketMessage(pkt, direction))
	if err != nil {
		p.log.Debug("failed to marshal packet message", "error", err)
		return
	}

	token := p.client.Publish(p.packetsTopic, 0, false, data)
	if !token.WaitTimeout(publishTimeout) {
		p.log.Debug("packet publish timed out")
	}
}

// connect creates and connects the Paho MQTT client.
func (p *Publisher) connect(ctx context.Context) error {
	clientID := p.cfg.ClientID
	if clientID == "" {
		clientID = "meshcore-observer-" + p.cfg.PublicKeyHex[:8]
	}

	broker := p.cfg.Broker
	isWSS := strings.HasPrefix(broker, "wss://")

	opts := paho.NewClientOptions().
		AddBroker(broker).
		SetClientID(clientID).
		SetAutoReconnect(true).
		SetMaxReconnectInterval(2 * time.Minute).
		SetKeepAlive(60 * time.Second).
		SetCleanSession(true).
		SetOrderMatters(false).
		SetOnConnectHandler(func(_ paho.Client) {
			p.mu.Lock()
			p.connected = true
			p.mu.Unlock()
			p.log.Info("connected to observer broker")
		}).
		SetConnectionLostHandler(func(_ paho.Client, err error) {
			p.mu.Lock()
			p.connected = false
			p.mu.Unlock()
			p.log.Warn("observer broker connection lost", "error", err)
		})

	if p.cfg.Auth.Method == "token" {
		// Token auth: generate a fresh JWT on every connect/reconnect
		opts.SetCredentialsProvider(func() (string, string) {
			token := GenerateToken(p.cfg.PrivateKey, p.cfg.PublicKeyHex, TokenConfig{
				Audience: p.cfg.Auth.Audience,
				Client:   p.cfg.ClientVersion,
			}, defaultTokenTTL)
			username := MQTTUsername(p.cfg.PublicKeyHex)
			p.log.Debug("generated auth token", "username", username)
			return username, token
		})
	} else if p.cfg.Auth.Method == "meshomatic" {
		// MeshOMatic nonce auth: fresh nonce + Ed25519 signature each connect.
		// Password is one-shot (broker replay-caches the nonce), so paho's
		// auto-reconnect must regenerate via the credentials provider.
		opts.SetCredentialsProvider(func() (string, string) {
			pw, err := GenerateMeshomaticPassword(p.cfg.PrivateKey)
			if err != nil {
				p.log.Error("meshomatic password generation failed", "error", err)
				return "", ""
			}
			username := MQTTUsername(p.cfg.PublicKeyHex)
			p.log.Debug("generated meshomatic credentials", "username", username)
			return username, pw
		})
	} else if p.cfg.Username != "" {
		opts.SetUsername(p.cfg.Username)
		opts.SetPassword(p.cfg.Password)
	}

	// TLS config: needed for both tls:// and wss:// (gorilla/websocket uses it)
	if p.cfg.UseTLS || isWSS {
		opts.SetTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12})
	}

	// No will message: the observer firmware sends none, and meshcore-hub
	// treats an "offline" status as a sign of life.

	p.client = paho.NewClient(opts)

	p.log.Info("connecting to observer broker",
		"broker", broker,
		"client_id", clientID,
		"auth", p.cfg.Auth.Method)

	token := p.client.Connect()
	if !token.WaitTimeout(connectTimeout) {
		p.client.Disconnect(0)
		return fmt.Errorf("observer MQTT connect timed out after %v", connectTimeout)
	}
	if err := token.Error(); err != nil {
		return fmt.Errorf("observer MQTT connect: %w", err)
	}

	p.mu.Lock()
	p.connected = true
	p.mu.Unlock()

	p.log.Info("observer publisher started",
		"broker", broker,
		"status_topic", p.statusTopic,
		"packets_topic", p.packetsTopic)

	return nil
}

// publishStatus publishes an online status message.
func (p *Publisher) publishStatus() {
	p.mu.Lock()
	ok := p.connected
	p.mu.Unlock()
	if !ok {
		return
	}

	data, err := marshal(p.buildStatusPayload())
	if err != nil {
		p.log.Debug("failed to marshal status message", "error", err)
		return
	}

	token := p.client.Publish(p.statusTopic, 0, false, data)
	if !token.WaitTimeout(publishTimeout) {
		p.log.Debug("status publish timed out")
	}
}

// statusMessage is the /status payload. Field order follows the observer
// firmware.
type statusMessage struct {
	Status          string       `json:"status"`
	Timestamp       string       `json:"timestamp"`
	Origin          string       `json:"origin"`
	OriginID        string       `json:"origin_id"`
	Model           string       `json:"model"`
	FirmwareVersion string       `json:"firmware_version"`
	ClientVersion   string       `json:"client_version"`
	Repeat          string       `json:"repeat"`
	Stats           *statusStats `json:"stats,omitempty"`
}

// statusStats holds only values a radio-less node actually has. Consumers
// store battery, airtime, noise floor and error counts as real measurements,
// so those are left out rather than sent as zeros.
type statusStats struct {
	UptimeSecs      uint32 `json:"uptime_secs"`
	PacketsSent     uint32 `json:"packets_sent"`
	PacketsReceived uint32 `json:"packets_received"`
}

// buildStatusPayload builds an online status message. A radio-less node has no
// radio parameters, so "radio" is omitted.
func (p *Publisher) buildStatusPayload() statusMessage {
	msg := statusMessage{
		Status:          "online",
		Timestamp:       p.now().UTC().Format(timestampLayout),
		Origin:          p.cfg.Name,
		OriginID:        strings.ToUpper(p.cfg.PublicKeyHex),
		Model:           p.cfg.Model,
		FirmwareVersion: p.cfg.FirmwareVersion,
		ClientVersion:   p.cfg.ClientVersion,
		Repeat:          "off",
	}
	if p.cfg.Repeat != nil && p.cfg.Repeat() {
		msg.Repeat = "on"
	}
	if p.cfg.Stats != nil {
		s := p.cfg.Stats()
		msg.Stats = &statusStats{
			UptimeSecs:      s.UptimeSecs,
			PacketsSent:     s.PacketsSent,
			PacketsReceived: s.PacketsReceived,
		}
	}
	return msg
}

// classify decides whether to publish a packet and with which direction.
// Received packets are published as "rx". Outbound (PacketSourceLocal) packets
// are published only when they are our own self-advert, as "tx"; other outbound
// traffic (forwarded floods, responses) is dropped to avoid double-reporting.
func (p *Publisher) classify(pkt *codec.Packet, src transport.PacketSource) (direction string, publish bool) {
	if src == transport.PacketSourceLocal {
		if !p.isSelfAdvert(pkt) {
			return "", false
		}
		return "tx", true
	}
	return "rx", true
}

// isSelfAdvert reports whether pkt is an ADVERT carrying our own public key.
// The advert payload begins with the advertiser's 32-byte pubkey (firmware
// compares the same way).
func (p *Publisher) isSelfAdvert(pkt *codec.Packet) bool {
	if pkt.PayloadType() != codec.PayloadTypeAdvert {
		return false
	}
	if len(pkt.Payload) < 32 {
		return false
	}
	return bytes.Equal(pkt.Payload[:32], p.pubKey[:])
}

// packetMessage is the /packets payload. Numbers are strings, as every
// uploader sends them. SNR, RSSI and score are omitted: our transports carry
// no RF measurements, and consumers would store anything we sent as real.
type packetMessage struct {
	Timestamp  string   `json:"timestamp"`
	Hash       string   `json:"hash"`
	Origin     string   `json:"origin"`
	Type       string   `json:"type"`
	Direction  string   `json:"direction"`
	Time       string   `json:"time"`
	Date       string   `json:"date"`
	Len        string   `json:"len"`
	PacketType string   `json:"packet_type"`
	Route      string   `json:"route"`
	PayloadLen string   `json:"payload_len"`
	Raw        string   `json:"raw"`
	OriginID   string   `json:"origin_id"`
	Path       []string `json:"path,omitempty"`
}

// buildPacketMessage builds a packet message. Times are UTC, with the date day
// first. Consumers recompute what they need from raw, but meshcore-hub groups
// receptions across observers by hash and counts hops from path.
func (p *Publisher) buildPacketMessage(pkt *codec.Packet, direction string) packetMessage {
	now := p.now().UTC()

	route := "F"
	if pkt.IsDirect() {
		route = "D"
	}

	hash := dedupe.CalculatePacketHash(pkt)

	msg := packetMessage{
		Timestamp:  now.Format(timestampLayout),
		Hash:       strings.ToUpper(hex.EncodeToString(hash[:])),
		Origin:     p.cfg.Name,
		Type:       "PACKET",
		Direction:  direction,
		Time:       now.Format("15:04:05"),
		Date:       now.Format("02/01/2006"),
		Len:        fmt.Sprintf("%d", pkt.GetRawLength()),
		PacketType: fmt.Sprintf("%d", pkt.PayloadType()),
		Route:      route,
		PayloadLen: fmt.Sprintf("%d", len(pkt.Payload)),
		Raw:        strings.ToUpper(hex.EncodeToString(pkt.WriteTo())),
		OriginID:   strings.ToUpper(p.cfg.PublicKeyHex),
	}

	// One lowercase hex hash per hop, in the packet's own hash size.
	if hashSize := int(pkt.PathHashSize); pkt.IsDirect() && pkt.HopCount() > 0 && hashSize > 0 {
		for i := 0; i+hashSize <= len(pkt.Path); i += hashSize {
			msg.Path = append(msg.Path, hex.EncodeToString(pkt.Path[i:i+hashSize]))
		}
	}

	return msg
}

// marshal encodes v as JSON without escaping <, > and &, which the observer
// firmware doesn't escape either (a node named "Lobby & Co" stays readable).
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
