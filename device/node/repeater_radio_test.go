package node

import "testing"

// Firmware CommonRadioPrefs: "get radio" is freq,bw,sf,cr and "get freq" the
// frequency alone.
func TestRepeaterRadioKeys(t *testing.T) {
	n, _ := newTestRepeater(t, "admin", "")
	steps := []struct{ cmd, want string }{
		{"get radio", "> 869.6179809,62.5,8,5"},
		{"set radio 915,250,11,5", "OK"},
		{"get radio", "> 915.0,250,11,5"},
		{"get freq", "> 915.0"},
		{"set radio 915,250,13,5", "Error, invalid radio params"},
		{"get radio", "> 915.0,250,11,5"},
	}
	for _, s := range steps {
		if got := n.cli.Execute(s.cmd); got != s.want {
			t.Errorf("%q = %q, want %q", s.cmd, got, s.want)
		}
	}
	if p := n.base.Router.Radio(); p.SpreadingFactor != 11 || p.BandwidthKHz != 250 {
		t.Errorf("router radio = %+v", p)
	}
}
