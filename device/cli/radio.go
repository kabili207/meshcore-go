package cli

import (
	"strconv"
	"strings"
)

// ParseRadio parses a "set radio freq,bw,sf,cr" value and applies firmware's
// range checks (CommonRadioPrefs::handleCommand): 150-2500 MHz, 7-500 kHz,
// SF 5-12 and CR 5-8.
func ParseRadio(v string) (freqMHz, bwKHz float64, sf, cr uint8, ok bool) {
	parts := strings.Split(v, ",")
	if len(parts) != 4 {
		return 0, 0, 0, 0, false
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	freq, errF := strconv.ParseFloat(parts[0], 64)
	bw, errB := strconv.ParseFloat(parts[1], 64)
	s, errS := strconv.ParseUint(parts[2], 10, 8)
	c, errC := strconv.ParseUint(parts[3], 10, 8)
	if errF != nil || errB != nil || errS != nil || errC != nil ||
		freq < 150 || freq > 2500 || bw < 7 || bw > 500 || s < 5 || s > 12 || c < 5 || c > 8 {
		return 0, 0, 0, 0, false
	}
	return freq, bw, uint8(s), uint8(c), true
}

// Ftoa3 formats f the way firmware's StrHelper::ftoa3 does: rounded to three
// decimals, with trailing zeros and a bare point dropped ("62.5", "250").
func Ftoa3(f float32) string {
	half := float32(0.5)
	if f < 0 {
		half = -half
	}
	v := int32(f*1000 + half)
	w, d := v/1000, v%1000
	if d < 0 {
		d = -d
	}
	s := strconv.Itoa(int(w)) + "." + strconv.Itoa(int(1000 + d))[1:]
	s = strings.TrimRight(s, "0")
	return strings.TrimSuffix(s, ".")
}
