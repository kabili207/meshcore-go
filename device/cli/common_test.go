package cli

import (
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/advert"
)

func TestPasswordKeys(t *testing.T) {
	admin, guest, ro := "admin", "guest", ""
	d := New()
	PasswordKeys(d, Passwords{Admin: &admin, Guest: &guest, ReadOnly: &ro})
	var saved [][2]string
	d.AfterSet(func(k, v string) { saved = append(saved, [2]string{k, v}) })

	for _, tc := range []struct{ cmd, want string }{
		{"password guest", "Error, must differ from guest and ro passwords"},
		{"password a much longer password", "password now: a much longer p"}, // firmware keeps 15 bytes
		{"set ro.password guest", "Error, must differ from admin and guest passwords"},
		{"set ro.password ro", "OK"},
		{"password ro", "Error, must differ from guest and ro passwords"},
		{"set guest.password ro", "Error, must differ from admin and ro passwords"},
		{"get password", "??: password"},
	} {
		if got := d.Execute(tc.cmd); got != tc.want {
			t.Errorf("%q = %q, want %q", tc.cmd, got, tc.want)
		}
	}
	if admin != "a much longer p" {
		t.Errorf("admin = %q", admin)
	}
	if len(saved) == 0 || saved[0] != [2]string{"password", "a much longer password"} {
		t.Errorf("saved = %v, want the password change first", saved)
	}

	// A saved admin password restores like any other setting.
	if err := d.Load("password", "restored"); err != nil || admin != "restored" {
		t.Errorf("Load password: %v, admin %q", err, admin)
	}
}

func TestAdvertIntervalKeys(t *testing.T) {
	var local, flood uint8 = 1, 47
	l, f := AdvertIntervalKeys(func() uint8 { return local }, func(v uint8) { local = v },
		func() uint8 { return flood }, func(v uint8) { flood = v })

	if got := l.Get(); got != "2" {
		t.Errorf("local = %q, want 2 (minutes)", got)
	}
	for v, want := range map[string]uint8{"0": 0, "60": 30, "240": 120} {
		if err := l.Set(v); err != nil || local != want {
			t.Errorf("local %s: %v, stored %d, want %d", v, err, local, want)
		}
	}
	for _, v := range []string{"1", "59", "241", "x"} {
		if err := l.Set(v); err == nil {
			t.Errorf("local %s accepted", v)
		}
	}
	for v, want := range map[string]uint8{"0": 0, "3": 3, "168": 168} {
		if err := f.Set(v); err != nil || flood != want {
			t.Errorf("flood %s: %v, stored %d", v, err, flood)
		}
	}
	for _, v := range []string{"2", "169", "255"} {
		if err := f.Set(v); err == nil {
			t.Errorf("flood %s accepted", v)
		}
	}
}

func TestIdentityKeys(t *testing.T) {
	ad := &codec.AdvertAppData{Name: "node"}
	d := New()
	IdentityKeys(d, ad)
	if got := d.Execute("set lat −12.5"); got != "OK" || ad.Lat == nil || *ad.Lat != -12.5 {
		t.Errorf("set lat with U+2212 = %q, lat %v", got, ad.Lat)
	}
	if got := d.Execute("set name other"); got != "OK" || ad.Name != "other" {
		t.Errorf("set name = %q, name %q", got, ad.Name)
	}
	if got := d.Execute("set name bad:name"); got != "Error, bad chars" {
		t.Errorf("set name bad:name = %q", got)
	}
}

func TestHardwareKeys(t *testing.T) {
	d := New()
	HardwareKeys(d)
	for cmd, want := range map[string]string{
		"get bridge.type":        "> none",
		"get pwrmgt.support":     "> unsupported",
		"get adc.multiplier":     "Error: unsupported",
		"set adc.multiplier 1.5": "Error: unsupported",
	} {
		if got := d.Execute(cmd); got != want {
			t.Errorf("%q = %q, want %q", cmd, got, want)
		}
	}
}

func TestAdvertLocKey(t *testing.T) {
	policy := advert.LocationPrefs
	d := New()
	d.Key("advert.loc", AdvertLocKey(func() advert.LocationPolicy { return policy }, func(p advert.LocationPolicy) { policy = p }))
	if got := d.Execute("get advert.loc"); got != "> prefs" {
		t.Errorf("get = %q", got)
	}
	for _, tt := range []struct {
		value string
		want  advert.LocationPolicy
		reply string
	}{
		{"none", advert.LocationNone, "OK"},
		{"sharex", advert.LocationShare, "OK"}, // firmware matches the prefix
		{"prefs", advert.LocationPrefs, "OK"},
		{"gps", advert.LocationPrefs, "Error, invalid policy"},
		{" none", advert.LocationPrefs, "Error, invalid policy"},
	} {
		if got := d.Execute("set advert.loc " + tt.value); got != tt.reply || policy != tt.want {
			t.Errorf("set %q = %q, policy %d; want %q, %d", tt.value, got, policy, tt.reply, tt.want)
		}
	}
	if got := d.Execute("get advert.loc"); got != "> prefs" {
		t.Errorf("get after set = %q", got)
	}
}
