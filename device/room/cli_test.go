package room

import (
	"encoding/hex"
	"fmt"
	"github.com/kabili207/meshcore-go/device/router"
	"strings"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/cli"
)

func TestRoomCLI_GetSetName(t *testing.T) {
	h := newTestHarness(t)

	if got := h.server.ExecuteCLI("set name Lobby"); got != "OK" {
		t.Fatalf("set name = %q, want OK", got)
	}
	if got := h.server.ExecuteCLI("get name"); got != "> Lobby" {
		t.Errorf("get name = %q, want Lobby", got)
	}
}

func TestRoomCLI_LatValidation(t *testing.T) {
	h := newTestHarness(t)

	if got := h.server.ExecuteCLI("set lat 37.5"); got != "OK" {
		t.Errorf("set lat = %q, want OK", got)
	}
	if got := h.server.ExecuteCLI("get lat"); got != "> 37.500000" {
		t.Errorf("get lat = %q, want 37.500000", got)
	}
	if got := h.server.ExecuteCLI("set lat nope"); got != "Error: bad latitude" {
		t.Errorf("set bad lat = %q, want 'Error: bad latitude'", got)
	}
}

func TestRoomCLI_AllowReadOnly(t *testing.T) {
	h := newTestHarness(t)

	// Harness config sets AllowReadOnly = true.
	if got := h.server.ExecuteCLI("get allow.read.only"); got != "> on" {
		t.Errorf("get allow.read.only = %q, want on", got)
	}
	if got := h.server.ExecuteCLI("set allow.read.only off"); got != "OK" {
		t.Errorf("set allow.read.only off = %q, want OK", got)
	}
	if got := h.server.ExecuteCLI("get allow.read.only"); got != "> off" {
		t.Errorf("get allow.read.only = %q, want off", got)
	}
	// As in firmware, anything but "on" turns it off.
	h.server.cfg.AllowReadOnly = true
	if got := h.server.ExecuteCLI("set allow.read.only maybe"); got != "OK" || h.server.cfg.AllowReadOnly {
		t.Errorf("set maybe = %q, AllowReadOnly = %v", got, h.server.cfg.AllowReadOnly)
	}
}

func TestRoomCLI_ReadOnlyKeys(t *testing.T) {
	h := newTestHarness(t)

	want := "> " + strings.ToUpper(hex.EncodeToString(h.server.cfg.PublicKey[:]))
	if got := h.server.ExecuteCLI("get public.key"); got != want {
		t.Errorf("get public.key = %q, want %q", got, want)
	}
	if got := h.server.ExecuteCLI("get role"); got != "> room_server" {
		t.Errorf("get role = %q, want room_server", got)
	}
	// public.key is read-only.
	if got := h.server.ExecuteCLI("set public.key zzz"); got != "unknown config: public.key zzz" {
		t.Errorf("set read-only key = %q, want unknown config", got)
	}
}

func TestRoomCLI_PathHashModeValidation(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("set path.hash.mode 5"); got != "Error, must be 0,1, or 2" {
		t.Errorf("set path.hash.mode 5 = %q", got)
	}
	if got := h.server.ExecuteCLI("set path.hash.mode 1"); got != "OK" {
		t.Errorf("set path.hash.mode 1 = %q, want OK", got)
	}
	if got := h.server.ExecuteCLI("get path.hash.mode"); got != "> 1" {
		t.Errorf("get path.hash.mode = %q, want 1", got)
	}
}

func TestRoomCLI_Unknown(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("get nope"); got != "??: nope" {
		t.Errorf("get unknown = %q", got)
	}
	if got := h.server.ExecuteCLI("frobnicate"); got != "Unknown command" {
		t.Errorf("unknown command = %q", got)
	}
}

func TestRoomCLI_Version(t *testing.T) {
	h := newTestHarness(t)

	// With no build date, the reply still carries the firmware version and a
	// "(Build: ...)" portion the phone apps parse.
	want := cli.FirmwareVersion + " (Build: unknown)"
	if got := h.server.ExecuteCLI("ver"); got != want {
		t.Errorf("ver = %q, want %q", got, want)
	}
	// "version" is an alias for "ver".
	if got := h.server.ExecuteCLI("version"); got != want {
		t.Errorf("version = %q, want %q", got, want)
	}

	// A caller-supplied build date is formatted the firmware way.
	h.server.cfg.FirmwareBuildDate = "6 Jun 2026"
	h.server.cli = h.server.buildCLI()
	want = cli.FirmwareVersion + " (Build: 6 Jun 2026)"
	if got := h.server.ExecuteCLI("ver"); got != want {
		t.Errorf("ver = %q, want %q", got, want)
	}

	// An explicit Version override wins verbatim.
	h.server.cfg.Version = "custom-build"
	h.server.cli = h.server.buildCLI()
	if got := h.server.ExecuteCLI("ver"); got != "custom-build" {
		t.Errorf("ver override = %q, want custom-build", got)
	}
}

func TestRoomCLI_AfterSetHook(t *testing.T) {
	h := newTestHarness(t)
	var gotKey, gotVal string
	// SetOnSettingChanged rebuilds the dispatcher so a hook wired after
	// construction takes effect (the common case for the room server app).
	h.server.SetOnSettingChanged(func(k, v string) { gotKey, gotVal = k, v })

	h.server.ExecuteCLI("set name Hall")
	if gotKey != "name" || gotVal != "Hall" {
		t.Errorf("OnSettingChanged(%q,%q), want (name, Hall)", gotKey, gotVal)
	}
}

func TestRoomCLI_NodeHooks(t *testing.T) {
	h := newTestHarness(t)

	// Without hooks wired, the node-level keys are not registered.
	if got := h.server.ExecuteCLI("get advert.interval"); !strings.HasPrefix(got, "??:") {
		t.Errorf("advert.interval before hooks = %q, want unknown-key error", got)
	}

	local, flood := uint8(1), uint8(47)
	acks := 0
	h.server.SetNodeHooks(NodeHooks{
		GetLocalAdvertInterval: func() uint8 { return local },
		SetLocalAdvertInterval: func(v uint8) { local = v },
		GetFloodAdvertInterval: func() uint8 { return flood },
		SetFloodAdvertInterval: func(v uint8) { flood = v },
		GetMultiAcks:           func() int { return acks },
		SetMultiAcks:           func(v int) { acks = v },
	})

	// Firmware shows the local interval in minutes but stores 2-minute units.
	if got := h.server.ExecuteCLI("get advert.interval"); got != "> 2" {
		t.Errorf("get advert.interval = %q, want 2", got)
	}
	if got := h.server.ExecuteCLI("set advert.interval 120"); got != "OK" || local != 60 {
		t.Errorf("set advert.interval 120 = %q (local=%d), want OK/60", got, local)
	}
	if got := h.server.ExecuteCLI("set flood.advert.interval 12"); got != "OK" || flood != 12 {
		t.Errorf("set flood.advert.interval = %q (flood=%d), want OK/12", got, flood)
	}
	if got := h.server.ExecuteCLI("set multi.acks 2"); got != "OK" || acks != 2 {
		t.Errorf("set multi.acks = %q (acks=%d), want OK/2", got, acks)
	}
	for _, cmd := range []string{"set advert.interval nope", "set advert.interval 59", "set advert.interval 242"} {
		if got := h.server.ExecuteCLI(cmd); got != "Error: interval range is 60-240 minutes" {
			t.Errorf("%s = %q, want range error", cmd, got)
		}
	}
	for _, cmd := range []string{"set flood.advert.interval 2", "set flood.advert.interval 169"} {
		if got := h.server.ExecuteCLI(cmd); got != "Error: interval range is 3-168 hours" {
			t.Errorf("%s = %q, want range error", cmd, got)
		}
	}
	if got := h.server.ExecuteCLI("set multi.acks -1"); !strings.Contains(got, "non-negative") {
		t.Errorf("set multi.acks -1 = %q, want non-negative error", got)
	}
}

func TestRoomCLI_ClockReports(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("clock"); !strings.HasSuffix(got, " UTC") {
		t.Errorf("clock = %q, want a UTC time string", got)
	}
	// Setting the clock is opt-in through OnSetClock.
	if got := h.server.ExecuteCLI("clock sync"); got != "unsupported" {
		t.Errorf("clock sync = %q, want unsupported", got)
	}
}

func TestRoomCLI_TimeRebootUnsupported(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("time 1000"); got != "unsupported" {
		t.Errorf("time without callback = %q, want unsupported", got)
	}
	if got := h.server.ExecuteCLI("reboot"); got != "unsupported" {
		t.Errorf("reboot without callback = %q, want unsupported", got)
	}
}

func TestRoomCLI_Callbacks(t *testing.T) {
	h := newTestHarness(t)
	var gotEpoch uint32
	rebooted := make(chan struct{}, 1)
	h.server.cfg.OnSetClock = func(e uint32) error { gotEpoch = e; return nil }
	h.server.cfg.OnReboot = func() { rebooted <- struct{}{} }
	h.server.cli = h.server.buildCLI()

	future := h.server.cfg.Clock.GetCurrentTime() + 1000
	if got := h.server.ExecuteCLI(fmt.Sprintf("time %d", future)); got != "OK - clock set: "+cli.FormatClock(future) {
		t.Errorf("time = %q, want OK - clock set", got)
	}
	if gotEpoch != future {
		t.Errorf("OnSetClock epoch = %d, want %d", gotEpoch, future)
	}
	if got := h.server.ExecuteCLI("reboot"); got != "OK" {
		t.Errorf("reboot = %q, want OK", got)
	}
	select {
	case <-rebooted:
	case <-time.After(time.Second):
		t.Fatal("OnReboot was not called")
	}
}

func TestRoomCLI_Password(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("password hunter2"); got != "password now: hunter2" {
		t.Errorf("password = %q, want firmware's echo", got)
	}
	if h.server.cfg.AdminPassword != "hunter2" {
		t.Errorf("AdminPassword = %q, want hunter2", h.server.cfg.AdminPassword)
	}
	if got := h.server.ExecuteCLI("password"); got != "Unknown command" {
		t.Errorf("password (no arg) = %q, want Unknown command", got)
	}
}

func TestRoomCLI_PasswordsMustDiffer(t *testing.T) {
	h := newTestHarness(t)
	h.server.cfg.AdminPassword = "admin"
	h.server.cfg.GuestPassword = "guest"

	if got := h.server.ExecuteCLI("password guest"); !strings.HasPrefix(got, "Error,") {
		t.Errorf("password equal to guest = %q, want an error", got)
	}
	if got := h.server.ExecuteCLI("set guest.password admin"); !strings.HasPrefix(got, "Error,") {
		t.Errorf("guest.password equal to admin = %q, want an error", got)
	}
	if h.server.cfg.AdminPassword != "admin" || h.server.cfg.GuestPassword != "guest" {
		t.Error("a refused change should leave both passwords alone")
	}
}

func TestRoomCLI_GetACL(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("get acl"); got != "(no clients)" {
		t.Errorf("empty acl = %q, want (no clients)", got)
	}
}

func TestRoomCLI_FloodCaps(t *testing.T) {
	h := newTestHarness(t)
	r := h.server.cfg.Router

	if got := h.server.ExecuteCLI("set flood.max 20"); got != "OK" {
		t.Fatalf("set flood.max = %q, want OK", got)
	}
	if r.GetMaxFloodHops() != 20 {
		t.Errorf("flood.max = %d, want 20", r.GetMaxFloodHops())
	}
	if got := h.server.ExecuteCLI("set flood.max.advert 5"); got != "OK" {
		t.Fatalf("set flood.max.advert = %q, want OK", got)
	}
	if r.GetMaxAdvertFloodHops() != 5 {
		t.Errorf("flood.max.advert = %d, want 5", r.GetMaxAdvertFloodHops())
	}
	if got := h.server.ExecuteCLI("set flood.max.unscoped 30"); got != "OK" {
		t.Fatalf("set flood.max.unscoped = %q, want OK", got)
	}
	if r.GetMaxUnscopedFloodHops() != 30 {
		t.Errorf("flood.max.unscoped = %d, want 30", r.GetMaxUnscopedFloodHops())
	}
	if got := h.server.ExecuteCLI("set flood.max nope"); got != "Error: expected a non-negative number" {
		t.Errorf("bad value = %q", got)
	}
}

func TestRoomCLI_OwnerInfo(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("set owner.info café owner"); got != "OK" {
		t.Fatalf("set owner.info = %q, want OK", got)
	}
	if h.server.cfg.OwnerInfo != "café owner" {
		t.Errorf("OwnerInfo = %q", h.server.cfg.OwnerInfo)
	}
	if got := h.server.ExecuteCLI("get owner.info"); got != "> café owner" {
		t.Errorf("get owner.info = %q", got)
	}
}

func TestRoomCLI_Stats(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("stats-packets"); !strings.Contains(got, "recv=") {
		t.Errorf("stats-packets = %q, want a recv= line", got)
	}
	if got := h.server.ExecuteCLI("stats-core"); !strings.Contains(got, "clients=") {
		t.Errorf("stats-core = %q, want a clients= line", got)
	}
	if got := h.server.ExecuteCLI("stats-radio"); got != "unsupported" {
		t.Errorf("stats-radio = %q, want unsupported", got)
	}
}

// Firmware v1.18 deprecates turning repeat on for a room server; turning it off
// and reading it still work.
func TestRoomCLI_RepeatDeprecated(t *testing.T) {
	h := newTestHarness(t)
	h.router.SetForwardPackets(true)

	for _, tc := range []struct{ cmd, want string }{
		{"get repeat", "> on"},
		{"set repeat on", "ERR - repeat now deprecated"},
		{"set repeat off", "OK"},
		{"get repeat", "> off"},
		{"set repeat on", "ERR - repeat now deprecated"},
		{"get repeat", "> off"},
	} {
		if got := h.server.ExecuteCLI(tc.cmd); got != tc.want {
			t.Errorf("%q = %q, want %q", tc.cmd, got, tc.want)
		}
	}
}

// Firmware's CommonCLI rejects node names containing [ ] \ : , ? *.
func TestRoomCLI_SetNameRejectsBadChars(t *testing.T) {
	h := newTestHarness(t)
	h.server.ExecuteCLI("set name Lobby")

	if got := h.server.ExecuteCLI("set name Lob*by"); got != "Error, bad chars" {
		t.Errorf("set name Lob*by = %q, want Error: bad chars", got)
	}
	if got := h.server.ExecuteCLI("get name"); got != "> Lobby" {
		t.Errorf("get name = %q, want Lobby unchanged", got)
	}
}

// Firmware's CommonCLI gives the room server "advert" (flood) and
// "advert.zerohop".
func TestCLIAdvertCommands(t *testing.T) {
	h := newTestHarness(t)
	var sent []bool
	h.server.SetNodeHooks(NodeHooks{SendAdvert: func(flood bool) { sent = append(sent, flood) }})

	for _, tc := range []struct{ cmd, want string }{
		{"advert", "OK - Advert sent"},
		{"advert.zerohop", "OK - zerohop advert sent"},
	} {
		if got := h.server.ExecuteCLI(tc.cmd); got != tc.want {
			t.Errorf("%s = %q, want %q", tc.cmd, got, tc.want)
		}
	}
	if len(sent) != 2 || !sent[0] || sent[1] {
		t.Errorf("sent = %v, want [true false]", sent)
	}
}

// Firmware ClientACL::applyPermissions, shared by the room server: a full key
// adds or updates a client, a guest role deletes one by key prefix.
func TestRoomCLI_SetPerm(t *testing.T) {
	h := newTestHarness(t)
	var id core.MeshCoreID
	for i := range id {
		id[i] = byte(0x90 + i)
	}
	full := hex.EncodeToString(id[:])

	if got := h.server.ExecuteCLI("setperm " + full[:6] + " 3"); got != "Err - invalid params" {
		t.Errorf("prefix add = %q", got)
	}
	if got := h.server.ExecuteCLI("setperm " + full + " 3"); got != "OK" {
		t.Errorf("full add = %q", got)
	}
	if c := h.server.cfg.Clients.GetClient(id); c == nil || c.Permissions != 3 {
		t.Fatalf("client = %+v, want perms 3", c)
	}
	if h.contacts.GetByPubKey(id) == nil {
		t.Error("setperm should add the client as a peer")
	}
	if got := h.server.ExecuteCLI("setperm " + full[:6] + " 0"); got != "OK" {
		t.Errorf("guest delete = %q", got)
	}
	if c := h.server.cfg.Clients.GetClient(id); c != nil {
		t.Errorf("client still present after guest setperm")
	}
	if h.contacts.GetByPubKey(id) != nil {
		t.Error("setperm to guest should remove the peer")
	}
}

// Firmware CommonRadioPrefs: "get radio" is freq,bw,sf,cr, and "set radio"
// range-checks all four.
func TestRoomCLI_Radio(t *testing.T) {
	h := newTestHarness(t)
	if got := h.server.ExecuteCLI("set radio 869.618,62.5,8,5"); got != "OK" {
		t.Fatalf("set radio = %q", got)
	}
	if got := h.server.ExecuteCLI("get radio"); got != "> 869.6179809,62.5,8,5" {
		t.Errorf("get radio = %q", got)
	}
	if p := h.router.Radio(); p.FrequencyMHz != 869.618 || p.BandwidthKHz != 62.5 || p.SpreadingFactor != 8 || p.CodingRate != 5 {
		t.Errorf("router radio = %+v, want the new settings", p)
	}
	if got := h.server.ExecuteCLI("get sf"); got != "> 8" {
		t.Errorf("get sf = %q, want 8", got)
	}
	for _, bad := range []string{"100,62.5,8,5", "869.6,62.5,13,5", "869.6,62.5,8", "x,62.5,8,5"} {
		if got := h.server.ExecuteCLI("set radio " + bad); got != "Error, invalid radio params" {
			t.Errorf("set radio %s = %q", bad, got)
		}
	}
	if got := h.server.ExecuteCLI("get radio"); got != "> 869.6179809,62.5,8,5" {
		t.Errorf("get radio after bad sets = %q", got)
	}
	if got := h.server.ExecuteCLI("set cr 7"); got != "OK" || h.router.Radio().CodingRate != 7 {
		t.Errorf("set cr 7 = %q, router CR %d", got, h.router.Radio().CodingRate)
	}
}

func TestRoomCLI_RegionDefaultRefreshesScope(t *testing.T) {
	h := newTestHarness(t)
	h.router.SetRegionMap(router.NewRegionMap(nil))

	h.server.ExecuteCLI("region default home")
	if got := h.router.DefaultRegionScope(); got != router.TransportKeyFromRegion("#home") {
		t.Error("region default should update the router's default scope")
	}
}

// A load that drops the default region clears the router's default scope, and
// the console's lines reach the loader before the room's own intercepts.
func TestRoomCLI_RegionLoad(t *testing.T) {
	h := newTestHarness(t)
	h.router.SetRegionMap(router.NewRegionMap(nil))
	h.server.ExecuteCLI("region default home")
	for _, line := range []string{"region load", " other F", "  room.post"} {
		if got := h.server.ExecuteCLI(line); got != "" {
			t.Fatalf("%q replied %q", line, got)
		}
	}
	if got := h.server.ExecuteCLI(""); got != "OK - loaded 2 regions" {
		t.Fatalf("end of load = %q", got)
	}
	if got := h.router.DefaultRegionScope(); got != (router.TransportKey{}) {
		t.Error("default scope survived the load that removed its region")
	}
}

// Firmware's room.post stores a post from the room itself, which every client
// then receives.
func TestRoomCLI_RoomPost(t *testing.T) {
	h := newTestHarness(t)
	for _, cmd := range []string{"room.post", "room.post   "} {
		if got := h.server.ExecuteCLI(cmd); got != "ERR empty message" {
			t.Errorf("%q = %q", cmd, got)
		}
	}
	if got := h.server.ExecuteCLI("room.post  " + strings.Repeat("x", 200)); got != "OK" {
		t.Fatalf("room.post = %q", got)
	}
	posts := h.posts.GetPostsSince(0)
	if len(posts) != 1 || posts[0].SenderID != core.MeshCoreID(h.server.cfg.PublicKey) {
		t.Fatalf("posts = %+v, want one from the room", posts)
	}
	content, err := codec.ParseTxtMsgContent(posts[0].Content)
	if err != nil {
		t.Fatal(err)
	}
	if content.Message != strings.Repeat("x", 150) {
		t.Errorf("post text is %d bytes, want 150", len(content.Message))
	}
}
