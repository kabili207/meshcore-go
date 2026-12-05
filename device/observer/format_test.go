package observer

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/cli"
)

// The expected format is docs/OBSERVER_MQTT.md: what CoreScope
// and meshcore-hub both read correctly, following the agessaman observer
// firmware where uploaders disagree.

// fixedNow is 2026-10-02 23:04:05 UTC, a time whose local date can differ from
// its UTC date, so a local-time bug shows up.
var fixedNow = time.Date(2026, 10, 2, 23, 4, 5, 123456000, time.UTC)

func decode(t *testing.T, v any) map[string]any {
	t.Helper()
	data, err := marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPacketMessage_Direct(t *testing.T) {
	p := New(PublisherConfig{PublicKeyHex: testPubKeyHex, Name: "Lobby & Co"})
	p.now = func() time.Time { return fixedNow.In(time.FixedZone("EST", -5*3600)) }

	pkt := &codec.Packet{
		Header:       (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeDirect,
		PathLen:      codec.PathInfo{HashSize: 2, HopCount: 2}.ToWireByte(),
		PathHashSize: 2,
		Path:         []byte{0xA1, 0xA2, 0xB1, 0xB2},
		Payload:      []byte{0xDE, 0xAD, 0xBE, 0xEF},
		SNR:          30, // x4 raw value; transports carry no real RF data
	}
	m := decode(t, p.buildPacketMessage(pkt, "rx"))

	for key, want := range map[string]any{
		"timestamp":   "2026-10-02T23:04:05.123456+00:00",
		"time":        "23:04:05",
		"date":        "02/10/2026", // day first, UTC
		"origin":      "Lobby & Co",
		"origin_id":   strings.ToUpper(testPubKeyHex),
		"type":        "PACKET",
		"direction":   "rx",
		"route":       "D",
		"packet_type": "2",
		"payload_len": "4",
	} {
		if m[key] != want {
			t.Errorf("%s = %v, want %v", key, m[key], want)
		}
	}
	raw, _ := m["raw"].(string)
	if raw == "" || raw != strings.ToUpper(raw) {
		t.Errorf("raw = %q, want uppercase hex of the frame", raw)
	}
	path, _ := m["path"].([]any)
	if len(path) != 2 || path[0] != "a1a2" || path[1] != "b1b2" {
		t.Errorf("path = %v, want [a1a2 b1b2] (one lowercase hex hash per hop)", m["path"])
	}
	// Both consumers store these as real measurements, so unknown values must
	// be left out rather than faked. duration was a meshcoretomqtt-only key.
	for _, key := range []string{"SNR", "RSSI", "score", "duration"} {
		if _, ok := m[key]; ok {
			t.Errorf("%s present (%v), want it omitted", key, m[key])
		}
	}
}

func TestPacketMessage_FloodHasNoPath(t *testing.T) {
	p := New(PublisherConfig{PublicKeyHex: testPubKeyHex})
	p.now = func() time.Time { return fixedNow }
	pkt := floodTextPacket()
	pkt.PathLen, pkt.PathHashSize, pkt.Path = 1, 1, []byte{0x42}

	m := decode(t, p.buildPacketMessage(pkt, "rx"))
	if m["route"] != "F" {
		t.Errorf("route = %v, want F", m["route"])
	}
	if _, ok := m["path"]; ok {
		t.Errorf("path = %v on a flood packet, want it omitted", m["path"])
	}
}

func TestStatusMessage(t *testing.T) {
	p := New(PublisherConfig{
		PublicKeyHex:  testPubKeyHex,
		Name:          "Lobby",
		ClientVersion: "meshcore-room-server/test",
		Stats:         func() Stats { return Stats{UptimeSecs: 3600, PacketsSent: 7, PacketsReceived: 9} },
	})
	p.now = func() time.Time { return fixedNow }

	m := decode(t, p.buildStatusPayload())
	for key, want := range map[string]any{
		"status":           "online",
		"timestamp":        "2026-10-02T23:04:05.123456+00:00",
		"origin":           "Lobby",
		"origin_id":        strings.ToUpper(testPubKeyHex),
		"model":            "meshcore-go",
		"firmware_version": cli.FirmwareVersion,
		"client_version":   "meshcore-room-server/test",
		"repeat":           "off",
	} {
		if m[key] != want {
			t.Errorf("%s = %v, want %v", key, m[key], want)
		}
	}
	// A radio-less node has no radio parameters to report.
	if _, ok := m["radio"]; ok {
		t.Errorf("radio = %v, want it omitted", m["radio"])
	}
	stats, _ := m["stats"].(map[string]any)
	for key, want := range map[string]float64{"uptime_secs": 3600, "packets_sent": 7, "packets_received": 9} {
		if stats[key] != want {
			t.Errorf("stats.%s = %v, want %v", key, stats[key], want)
		}
	}
	// No source for these on a radio-less node; zeros would be stored as real.
	for _, key := range []string{"battery_mv", "noise_floor", "tx_air_secs", "rx_air_secs", "recv_errors", "queue_len", "debug_flags"} {
		if _, ok := stats[key]; ok {
			t.Errorf("stats.%s present, want it omitted", key)
		}
	}
}

func TestIATAUppercased(t *testing.T) {
	p := New(PublisherConfig{PublicKeyHex: testPubKeyHex, IATA: "pdx"})
	if want := "meshcore/PDX/" + strings.ToUpper(testPubKeyHex) + "/packets"; p.packetsTopic != want {
		t.Errorf("packets topic = %q, want %q", p.packetsTopic, want)
	}
}

func TestStatusMessage_ModelAndRepeat(t *testing.T) {
	p := New(PublisherConfig{
		PublicKeyHex: testPubKeyHex,
		Model:        "meshcore-room-server",
		Repeat:       func() bool { return true },
	})
	m := decode(t, p.buildStatusPayload())
	if m["model"] != "meshcore-room-server" || m["repeat"] != "on" {
		t.Errorf("model = %v, repeat = %v, want meshcore-room-server and on", m["model"], m["repeat"])
	}
	if _, ok := m["stats"]; ok {
		t.Errorf("stats = %v without a Stats source, want it omitted", m["stats"])
	}
}
