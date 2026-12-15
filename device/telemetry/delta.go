package telemetry

import "math"

// MaxMinDeltasLen is the size of a subscriber's min-deltas block (firmware
// ClientInfo.extra.sensor.min_deltas).
const MaxMinDeltasLen = 14

// Changed reports whether any reading listed in minDeltas has moved by more than
// its minimum delta since prev, as firmware's telemHasChanged does. minDeltas is
// a CayenneLPP list of [channel][type][delta]. prev uses the same layout and
// must be as long. When something changed, prev is overwritten with the current
// values of every listed reading, ready for the next call. A listed reading
// missing from telem counts as 0.
func Changed(telem, minDeltas, prev []byte) bool {
	changed := false
	forEachDelta(minDeltas, func(i int, ch, typ uint8, sz int) {
		minDelta := lppGetFloat(minDeltas[i+2:i+2+sz], typ)
		pv := lppGetFloat(prev[i+2:i+2+sz], typ)
		if math.Abs(float64(findValue(telem, ch, typ)-pv)) > float64(minDelta) {
			changed = true
		}
	})
	if changed {
		forEachDelta(minDeltas, func(i int, ch, typ uint8, sz int) {
			prev[i], prev[i+1] = ch, typ
			lppPutFloat(prev[i+2:i+2+sz], findValue(telem, ch, typ), typ)
		})
	}
	return changed
}

// forEachDelta walks a min-deltas list. An entry cut short by the end of the
// list is skipped, where firmware would read past it.
func forEachDelta(minDeltas []byte, fn func(i int, ch, typ uint8, sz int)) {
	for i := 0; i+2 < len(minDeltas); {
		typ := minDeltas[i+1]
		sz := lppSize(typ)
		if i+2+sz > len(minDeltas) {
			return
		}
		fn(i, minDeltas[i], typ, sz)
		i += 2 + sz
	}
}

// findValue returns the first reading of the given channel and type in an LPP
// buffer, or 0 when there is none. Firmware's findTelemValue.
func findValue(buf []byte, channel, typ uint8) float32 {
	for i := 0; i+2 < len(buf); {
		ch, t := buf[i], buf[i+1]
		sz := lppSize(t)
		i += 2
		if i+sz > len(buf) {
			break
		}
		if ch == channel && t == typ {
			return lppGetFloat(buf[i:i+sz], t)
		}
		i += sz
	}
	return 0
}

// LPP type codes that differ from 1 byte, multiplier 1, unsigned.
const (
	lppAnalogInput   = 2
	lppAnalogOutput  = 3
	lppGenericSensor = 100
	lppLuminosity    = 101
	lppTemperature   = 103
	lppHumidity      = 104
	lppAccelerometer = 113
	lppPressure      = 115
	lppCurrent       = 117
	lppFrequency     = 118
	lppAltitude      = 121
	lppConcentration = 125
	lppPower         = 128
	lppDistance      = 130
	lppEnergy        = 131
	lppDirection     = 132
	lppUnixTime      = 133
	lppGyrometer     = 134
	lppColour        = 135
	lppGPS           = 136
	lppPolyline      = 240
)

// lppSize, lppMultiplier and lppSigned follow firmware's LPPData helpers,
// including a humidity multiplier of 10 where the LPP spec says 2.
func lppSize(typ uint8) int {
	switch typ {
	case lppGPS:
		return 9
	case lppPolyline:
		return 8
	case lppGyrometer, lppAccelerometer:
		return 6
	case lppGenericSensor, lppFrequency, lppDistance, lppEnergy, lppUnixTime:
		return 4
	case lppColour:
		return 3
	case lppAnalogInput, lppAnalogOutput, lppLuminosity, lppTemperature, lppConcentration,
		lppPressure, lppHumidity, lppAltitude, lppVoltage, lppCurrent, lppDirection, lppPower:
		return 2
	}
	return 1
}

func lppMultiplier(typ uint8) uint32 {
	switch typ {
	case lppCurrent, lppDistance, lppEnergy:
		return 1000
	case lppVoltage, lppAnalogInput, lppAnalogOutput:
		return 100
	case lppTemperature, lppPressure, lppHumidity:
		return 10
	}
	return 1
}

func lppSigned(typ uint8) bool {
	switch typ {
	case lppAltitude, lppTemperature, lppGyrometer, lppAnalogInput, lppAnalogOutput, lppGPS, lppAccelerometer:
		return true
	}
	return false
}

// lppGetFloat decodes a big-endian LPP value. Like firmware it accumulates into
// 32 bits, so the wider multi-axis types keep only their last 4 bytes, and are
// read unsigned where firmware's sign shift would overflow.
func lppGetFloat(b []byte, typ uint8) float32 {
	var v uint32
	for _, c := range b {
		v = v<<8 + uint32(c)
	}
	sign := float32(1)
	if lppSigned(typ) && len(b) <= 4 {
		bit := uint32(1) << (len(b)*8 - 1)
		if v&bit == bit {
			v = bit<<1 - v
			sign = -1
		}
	}
	return sign * (float32(v) / float32(lppMultiplier(typ)))
}

// lppPutFloat encodes value big-endian into b, as firmware's LPPData::putFloat.
func lppPutFloat(b []byte, value float32, typ uint8) {
	neg := value < 0
	if neg {
		value = -value
	}
	v := uint32(value * float32(lppMultiplier(typ)))
	if neg && lppSigned(typ) && len(b) < 4 {
		mask := uint32(1)<<(len(b)*8) - 1
		v = mask - v&mask + 1
	}
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}
