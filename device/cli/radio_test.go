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

func TestAirtimeKeys(t *testing.T) {
	factor := 1.0
	af, dc := AirtimeKeys(func() float64 { return factor }, func(f float64) { factor = f })
	if got := af.Get(); got != "1.0" {
		t.Errorf("af = %q, want 1.0", got)
	}
	if got := dc.Get(); got != "50.0%" {
		t.Errorf("dutycycle = %q, want 50.0%%", got)
	}
	if err := dc.Set("25"); err != nil || factor != 3 {
		t.Errorf("set dutycycle 25: err %v, af %v, want 3", err, factor)
	}
	if err := dc.Set("0.5"); err == nil {
		t.Error("dutycycle 0.5 accepted")
	}
	if err := af.Set("9.5"); err == nil {
		t.Error("af 9.5 accepted")
	}
	if err := af.Set("2"); err != nil || dc.Get() != "33.3%" {
		t.Errorf("af 2: err %v, dutycycle %q, want 33.3%%", err, dc.Get())
	}
	for _, v := range []string{"nan", "NaN", "inf"} {
		if af.Set(v) == nil || dc.Set(v) == nil {
			t.Errorf("%s accepted", v)
		}
	}
	if factor != 2 {
		t.Errorf("af = %v after refused values, want 2", factor)
	}
}
