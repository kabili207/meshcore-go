package cli

import "testing"

func TestParseRadio(t *testing.T) {
	freq, bw, sf, cr, ok := ParseRadio("869.618, 62.5,8,5")
	if !ok || freq != 869.618 || bw != 62.5 || sf != 8 || cr != 5 {
		t.Errorf("got %v %v %d %d %v", freq, bw, sf, cr, ok)
	}
	for _, bad := range []string{"", "915,250,11", "100,250,11,5", "915,5,11,5", "915,250,13,5", "915,250,11,9", "915,x,11,5"} {
		if _, _, _, _, ok := ParseRadio(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFtoa3(t *testing.T) {
	for in, want := range map[float32]string{62.5: "62.5", 250: "250", 7.8125: "7.813", 0: "0"} {
		if got := Ftoa3(in); got != want {
			t.Errorf("Ftoa3(%v) = %q, want %q", in, got, want)
		}
	}
}
