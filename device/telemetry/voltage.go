package telemetry

import "encoding/binary"

// lppVoltage is CayenneLPP's voltage type: 2 bytes, 0.01 V, unsigned. The
// go-cayenne-lib encoder has no voltage type, so it is written directly.
const lppVoltage = 116

// AppendVoltage appends a CayenneLPP voltage reading, which firmware adds for
// the battery on ChannelSelf ahead of any sensor readings.
func AppendVoltage(b []byte, channel uint8, milliVolts uint16) []byte {
	b = append(b, channel, lppVoltage)
	// Firmware passes volts as a float and CayenneLPP truncates volts*100, so
	// some readings land 0.01 V below milliVolts/10 (4200 mV gives 4.19 V).
	volts := float32(milliVolts) / 1000
	return binary.BigEndian.AppendUint16(b, uint16(volts*100))
}
