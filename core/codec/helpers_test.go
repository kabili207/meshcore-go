package codec

import "testing"

func TestValidTxtMsgText(t *testing.T) {
	header := []byte{1, 2, 3, 4, TxtTypePlain << 2}
	tests := []struct {
		name string
		body []byte
		want bool
	}{
		{"ascii", []byte("hello"), true},
		{"empty", nil, true},
		{"zero padding", []byte("hi\x00\x00\x00"), true},
		{"tab cr lf", []byte("a\tb\r\nc"), true},
		{"two byte utf-8", []byte("caf\xc3\xa9"), true},
		{"four byte utf-8", []byte("\xf0\x9f\x98\x80"), true},
		{"extended attempt byte", []byte("hi\x00\x05\x00"), true},
		{"control char", []byte("hi\x01"), false},
		{"attempt byte too small", []byte("hi\x00\x03"), false},
		{"attempt byte 0xff", []byte("hi\x00\xff"), false},
		{"non-zero after attempt byte", []byte("hi\x00\x05\x07"), false},
		{"non-zero later in padding", []byte("hi\x00\x00\x09"), false},
		{"overlong lead byte", []byte("\xc0\x80"), false},
		{"lead byte past 0xf4", []byte("\xf5\x80\x80\x80"), false},
		{"lone continuation", []byte("\x80"), false},
		{"truncated sequence", []byte("\xe2\x82"), false},
		{"bad continuation", []byte("\xc3\x28"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pt := append(append([]byte(nil), header...), tt.body...)
			if got := ValidTxtMsgText(pt, &TxtMsgContent{TxtType: TxtTypePlain}); got != tt.want {
				t.Errorf("ValidTxtMsgText(%q) = %v, want %v", tt.body, got, tt.want)
			}
		})
	}
}

// Signed text starts after the 4-byte sender prefix, which is binary.
func TestValidTxtMsgText_SignedSkipsPrefix(t *testing.T) {
	pt := []byte{1, 2, 3, 4, TxtTypeSigned << 2, 0x00, 0x01, 0xff, 0x80, 'h', 'i'}
	if !ValidTxtMsgText(pt, &TxtMsgContent{TxtType: TxtTypeSigned}) {
		t.Error("signed text with a binary sender prefix was rejected")
	}
	if ValidTxtMsgText(pt[:7], &TxtMsgContent{TxtType: TxtTypeSigned}) {
		t.Error("signed text shorter than its header was accepted")
	}
}

func TestCString(t *testing.T) {
	for _, tc := range []struct {
		in   []byte
		want string
	}{
		{[]byte{0}, ""},
		{[]byte("hi\x00"), "hi"},
		{[]byte("hi"), "hi"},
		{[]byte("a\x00bc"), "a"},
	} {
		if got := CString(tc.in); got != tc.want {
			t.Errorf("CString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTruncateUTF8(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"hello", 10, "hello"},
		{"hello", 3, "hel"},
		{"héllo", 2, "h"},
		{"héllo", 3, "hé"},
		{"hello", 0, ""},
		{"hello", -1, ""},
	} {
		if got := TruncateUTF8(tc.in, tc.n); got != tc.want {
			t.Errorf("TruncateUTF8(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}
