package telemetry

import "encoding/binary"

// lppVoltage is CayenneLPP's voltage type: 2 bytes, 0.01 V, unsigned. The
// go-cayenne-lib encoder has no voltage type, so it is written directly.
const lppVoltage = 116

// AppendVoltage appends a CayenneLPP voltage reading, which firmware adds for
// the battery on ChannelSelf ahead of any sensor readings.
func AppendVoltage(b []byte, channel uint8, milliVolts uint16) []byte {
	b = append(b, channel, lppVoltage)
	return binary.BigEndian.AppendUint16(b, milliVolts/10)
}
