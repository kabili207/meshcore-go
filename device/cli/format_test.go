package cli

import (
	"strings"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
)

// Firmware's CommonCLI takes a set value as the rest of the line, prefixes get
// replies with "> ", and words its errors per key.
func TestDispatcher_FirmwareReplies(t *testing.T) {
	var owner, guest string
	admin, ro := "admin", ""
	af := 1.0
	appData := &codec.AdvertAppData{}
	d := New()
	IdentityKeys(d, appData)
	d.Key("owner.info", OwnerInfoKey(&owner))
	PasswordKeys(d, Passwords{Admin: &admin, Guest: &guest, ReadOnly: &ro})
	afKey, dc := AirtimeKeys(func() float64 { return af }, func(v float64) { af = v })
	d.Key("af", afKey)
	d.Key("dutycycle", dc)
	d.Key("secret", ConfigKey{Get: func() string { return "s" }, SerialOnly: true})

	for _, tc := range []struct{ cmd, want string }{
		{"set name  two  spaces ", "OK"},
		{"get name", ">  two  spaces "},
		{"set name " + strings.Repeat("x", 40), "OK"},
		{"get name", "> " + strings.Repeat("x", MaxNameLen)},
		{"set name bad:name", "Error, bad chars"},
		{"set owner.info line one|line two", "OK"},
		{"get owner.info", "> line one|line two"},
		{"set guest.password secret", "OK"},
		{"set guest.password ", "OK"},
		{"get guest.password", "> "},
		{"set af  2 ", "OK"},
		{"set af 10", "ERROR: af must be 0-9"},
		{"set dutycycle 50", "OK - 50.0%"},
		{"set nope 1", "unknown config: nope 1"},
		{"get nope", "??: nope"},
		{"get secret", "> s"},
	} {
		if got := d.Execute(tc.cmd); got != tc.want {
			t.Errorf("%q = %q, want %q", tc.cmd, got, tc.want)
		}
	}
	if owner != "line one\nline two" {
		t.Errorf("owner.info stored %q, want a newline for '|'", owner)
	}
	if guest != "" {
		t.Errorf("guest.password = %q, want cleared", guest)
	}
	if got := d.ExecuteFrom(1000, "get secret"); got != "??: secret" {
		t.Errorf("remote get of a serial-only key = %q", got)
	}
}

func TestOwnerInfoTruncated(t *testing.T) {
	var owner string
	d := New().Key("owner.info", OwnerInfoKey(&owner))
	d.Execute("set owner.info " + strings.Repeat("a", 200))
	if len(owner) != MaxOwnerInfoLen {
		t.Errorf("owner.info kept %d bytes, want %d", len(owner), MaxOwnerInfoLen)
	}
}

func TestDispatcher_HandleCall(t *testing.T) {
	var got Call
	d := New().Handle("echo", func(c Call) string { got = c; return "ok" })
	d.ExecuteFrom(42, "echo  a b ")
	if got.Rest != " a b " || len(got.Args) != 2 || got.SenderTimestamp != 42 || !got.Remote() {
		t.Errorf("call = %+v", got)
	}
}

func TestClockCommands(t *testing.T) {
	var set uint32
	setFn := func(e uint32) error { set = e; return nil }
	// 2024-03-05 07:08:00 UTC
	const ts = 1709622480
	if got := FormatClock(ts); got != "07:08 - 5/3/2024 UTC" {
		t.Errorf("FormatClock = %q", got)
	}
	if got := ClockSync(ts, ts-1, setFn); got != "ERR: clock cannot go backwards" || set != 0 {
		t.Errorf("sync backwards = %q, set %d", got, set)
	}
	if got := ClockSync(ts-10, ts, setFn); got != "OK - clock set: "+FormatClock(ts+1) || set != ts+1 {
		t.Errorf("sync = %q, set %d", got, set)
	}
	if got := ClockSync(ts, ts+5, nil); got != "unsupported" {
		t.Errorf("sync without setter = %q", got)
	}
	if got := SetTime(ts, setFn, "1709622480"); got != "(ERR: clock cannot go backwards)" {
		t.Errorf("time now = %q", got)
	}
	if got := SetTime(ts, setFn, "1709622600"); got != "OK - clock set: "+FormatClock(1709622600) || set != 1709622600 {
		t.Errorf("time ahead = %q, set %d", got, set)
	}
}
