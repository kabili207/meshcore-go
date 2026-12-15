package serial

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Received text is cut to fit MaxFrameSize, as firmware does. An oversized
// frame made EncodeFrame fail and closed the app connection.
func TestMsgRecv_FitsFrame(t *testing.T) {
	prefix := make([]byte, 6)
	for _, text := range []string{
		strings.Repeat("x", 200),
		strings.Repeat("é", 100), // 2-byte runes, so the cut can land mid-rune
	} {
		for name, frame := range map[string][]byte{
			"contact v3": EncodeContactMsgRecv(true, 0, prefix, 0, TxtTypePlain, 0, text),
			"contact":    EncodeContactMsgRecv(false, 0, prefix, 0, TxtTypePlain, 0, text),
			"channel v3": EncodeChannelMsgRecv(true, 0, 0, 0, TxtTypePlain, 0, text),
			"channel":    EncodeChannelMsgRecv(false, 0, 0, 0, TxtTypePlain, 0, text),
		} {
			if len(frame) > MaxFrameSize || len(frame) < MaxFrameSize-1 {
				t.Errorf("%s: frame is %d bytes, want %d or one less", name, len(frame), MaxFrameSize)
			}
			if _, err := EncodeFrame(FrameNodeToApp, frame); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if !utf8.Valid(frame[len(frame)-4:]) {
				t.Errorf("%s: text ends in a partial rune", name)
			}
		}
	}

	short := EncodeContactMsgRecv(true, 0, prefix, 0, TxtTypePlain, 0, "hi")
	if got := string(short[16:]); got != "hi" {
		t.Errorf("short text = %q, want unchanged", got)
	}
}
