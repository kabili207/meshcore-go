package telemetry

import (
	"bytes"
	"testing"

	cayennelpp "github.com/TheThingsNetwork/go-cayenne-lib"
)

func reading(milliVolts uint16, temp float64) []byte {
	enc := cayennelpp.NewEncoder()
	enc.AddTemperature(ChannelSelf, temp)
	return AppendVoltage(enc.Bytes(), ChannelSelf, milliVolts)
}

// minDeltas watches the self voltage (0.10 V) and temperature (1.5 C).
var minDeltas = []byte{
	ChannelSelf, lppVoltage, 0x00, 0x0A,
	ChannelSelf, lppTemperature, 0x00, 0x0F,
}

func TestChanged(t *testing.T) {
	prev := make([]byte, len(minDeltas))

	if !Changed(reading(3700, 20), minDeltas, prev) {
		t.Fatal("first reading should differ from the zeroed snapshot")
	}
	want := []byte{
		ChannelSelf, lppVoltage, 0x01, 0x72, // 3.70 V
		ChannelSelf, lppTemperature, 0x00, 0xC8, // 20.0 C
	}
	if !bytes.Equal(prev, want) {
		t.Errorf("snapshot = % x, want % x", prev, want)
	}

	if Changed(reading(3750, 21), minDeltas, prev) {
		t.Error("moves within both deltas should not count as a change")
	}
	if !bytes.Equal(prev, want) {
		t.Error("the snapshot should only be taken on a change")
	}

	if !Changed(reading(3700, 18), minDeltas, prev) {
		t.Error("a 2 C drop exceeds the 1.5 C delta")
	}
	if prev[7] != 0xB4 { // 18.0 C
		t.Errorf("snapshot temperature byte = %#x, want 0xb4", prev[7])
	}
}

func TestChanged_NegativeTemperature(t *testing.T) {
	deltas := []byte{ChannelSelf, lppTemperature, 0x00, 0x0A}
	prev := make([]byte, len(deltas))
	Changed(reading(0, -5), deltas, prev)
	if prev[2] != 0xFF || prev[3] != 0xCE { // -5.0 C as int16 tenths
		t.Errorf("snapshot = % x, want ff ce", prev[2:])
	}
	if Changed(reading(0, -5.5), deltas, prev) {
		t.Error("-5.0 to -5.5 is within a 1.0 delta")
	}
}

func TestChanged_TruncatedEntry(t *testing.T) {
	deltas := []byte{ChannelSelf, lppTemperature, 0x00} // value cut short
	prev := make([]byte, len(deltas))
	if Changed(reading(3700, 20), deltas, prev) {
		t.Error("an entry cut short should be ignored")
	}
}
