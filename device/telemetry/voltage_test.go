package telemetry

import (
	"encoding/binary"
	"testing"
)

// Values from firmware's float math: (mV / 1000.0f) * 100, truncated.
func TestAppendVoltageMatchesFirmwareRounding(t *testing.T) {
	for mv, want := range map[uint16]uint16{4200: 419, 4150: 415, 3700: 370, 530: 52, 0: 0, 65535: 6553} {
		b := AppendVoltage(nil, ChannelSelf, mv)
		if b[0] != ChannelSelf || b[1] != 116 {
			t.Fatalf("header = %x", b[:2])
		}
		if got := binary.BigEndian.Uint16(b[2:]); got != want {
			t.Errorf("%d mV encoded as %d, want %d", mv, got, want)
		}
	}
}
