package router

import (
	"strings"
	"testing"
)

// runCLI splits a "region ..." command line (without the leading "region") and
// dispatches it.
func runCLI(m *RegionMap, line string, save func() error) string {
	return m.HandleCLICommand(strings.Fields(line), save)
}

func TestRegionCLIPutGetRemove(t *testing.T) {
	m := NewRegionMap(nil)

	if got := runCLI(m, "put #us", nil); got != "OK - (flood allowed)" {
		t.Fatalf("put: %q", got)
	}
	if m.FindByName("us") == nil {
		t.Fatal("put did not create the region")
	}

	// put allows flood, so get shows a trailing "F".
	if got := runCLI(m, "get us", nil); got != " #us F" {
		t.Errorf("get after put: %q, want %q", got, " #us F")
	}

	runCLI(m, "denyf us", nil)
	if got := runCLI(m, "get us", nil); got != " #us " {
		t.Errorf("get (denied): %q, want %q", got, " #us ")
	}
	if got := runCLI(m, "allowf us", nil); got != "OK" {
		t.Errorf("allowf: %q", got)
	}
	if got := runCLI(m, "get us", nil); got != " #us F" {
		t.Errorf("get (allowed): %q, want %q", got, " #us F")
	}

	if got := runCLI(m, "denyf us", nil); got != "OK" {
		t.Errorf("denyf: %q", got)
	}
	if m.FindByName("us").Flags&RegionDenyFlood == 0 {
		t.Error("denyf did not set the flag")
	}

	if got := runCLI(m, "remove us", nil); got != "OK" {
		t.Errorf("remove: %q", got)
	}
	if m.Count() != 0 {
		t.Errorf("count after remove = %d, want 0", m.Count())
	}
}

func TestRegionCLIPutWithParent(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #na", nil)
	if got := runCLI(m, "put #us na", nil); got != "OK - (flood allowed)" {
		t.Fatalf("put with parent: %q", got)
	}

	us := m.FindByName("us")
	na := m.FindByName("na")
	if us == nil || na == nil || us.Parent != na.ID {
		t.Error("child region not parented to #na")
	}

	// get shows the parent in parentheses.
	if got := runCLI(m, "get us", nil); got != " #us (#na) F" {
		t.Errorf("get with parent: %q, want %q", got, " #us (#na) F")
	}

	if got := runCLI(m, "put #x #missing", nil); got != "Err - unknown parent" {
		t.Errorf("put with missing parent: %q", got)
	}
}

func TestRegionCLIRemoveErrors(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #parent", nil)
	runCLI(m, "put #child parent", nil)

	if got := runCLI(m, "remove parent", nil); got != "Err - not empty" {
		t.Errorf("remove with children: %q", got)
	}
	if got := runCLI(m, "remove #nope", nil); got != "Err - not found" {
		t.Errorf("remove missing: %q", got)
	}
}

func TestRegionCLIHome(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #us", nil)

	if got := runCLI(m, "home", nil); got != " home is *" {
		t.Errorf("home (default): %q", got)
	}
	if got := runCLI(m, "home us", nil); got != " home is now #us" {
		t.Errorf("home set: %q", got)
	}
	if got := runCLI(m, "home", nil); got != " home is #us" {
		t.Errorf("home (after set): %q", got)
	}
	if got := runCLI(m, "home #missing", nil); got != "Err - unknown region" {
		t.Errorf("home missing: %q", got)
	}
}

func TestRegionCLIList(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #us", nil)
	runCLI(m, "allowf us", nil)
	runCLI(m, "put #eu", nil) // put allows flood, as in firmware
	runCLI(m, "denyf eu", nil)

	// Wildcard defaults to flood-allowed, so it shows in "allowed".
	if got := runCLI(m, "list allowed", nil); got != "*,us" {
		t.Errorf("list allowed: %q, want %q", got, "*,us")
	}
	if got := runCLI(m, "list denied", nil); got != "eu" {
		t.Errorf("list denied: %q, want %q", got, "eu")
	}
	if got := runCLI(m, "list bogus", nil); got != "Err - use 'allowed' or 'denied'" {
		t.Errorf("list bogus: %q", got)
	}
}

func TestRegionCLISave(t *testing.T) {
	m := NewRegionMap(nil)

	if got := runCLI(m, "save", nil); got != "Err - save not supported" {
		t.Errorf("save without callback: %q", got)
	}

	saved := false
	ok := func() error { saved = true; return nil }
	if got := runCLI(m, "save", ok); got != "OK" || !saved {
		t.Errorf("save with callback: %q saved=%v", got, saved)
	}

	failErr := func() error { return errTest }
	if got := runCLI(m, "save", failErr); got != "Err - save failed" {
		t.Errorf("save failure: %q", got)
	}
}

func TestRegionCLIUnknownAndExport(t *testing.T) {
	m := NewRegionMap(nil)
	na := m.PutRegion("#na", 0, 0)
	allowFlood(na)

	// Bare "region" dumps the hierarchy, wildcard first. With no home set it
	// defaults to the wildcard (id 0), which is marked "^".
	if got := runCLI(m, "", nil); !strings.HasPrefix(got, "*^ F") {
		t.Errorf("bare region export: %q", got)
	}
	if got := runCLI(m, "frobnicate", nil); got != "Err - ??" {
		t.Errorf("unknown subcommand: %q", got)
	}
	if got := runCLI(m, "allowf", nil); got != "Err - unknown region" {
		t.Errorf("allowf without name: %q", got)
	}
}

var errTest = errTestType("boom")

type errTestType string

func (e errTestType) Error() string { return string(e) }

func TestRegionCLIDefault(t *testing.T) {
	m := NewRegionMap(nil)
	saves := 0
	save := func() error { saves++; return nil }

	if got := runCLI(m, "default", save); got != " default scope is <null>" {
		t.Errorf("default (unset): %q", got)
	}

	// An unknown name is created, and the default always allows flood.
	if got := runCLI(m, "default #metro", save); got != " default scope is now #metro" {
		t.Errorf("default create: %q", got)
	}
	def := m.DefaultRegion()
	if def == nil || def.Name != "#metro" || def.Parent != 0 {
		t.Fatalf("default region = %+v, want #metro under the wildcard", def)
	}
	if def.Flags&RegionDenyFlood != 0 {
		t.Error("a new default region should allow flood")
	}

	runCLI(m, "put #us", nil)
	runCLI(m, "denyf us", nil)
	if got := runCLI(m, "default us", save); got != " default scope is now #us" {
		t.Errorf("default existing: %q", got)
	}
	if m.FindByName("us").Flags&RegionDenyFlood != 0 {
		t.Error("setting an existing region as default should allow flood on it")
	}
	if got := runCLI(m, "default", save); got != " default scope is #us" {
		t.Errorf("default (after set): %q", got)
	}

	if got := runCLI(m, "default <null>", save); got != " default scope is now <null>" {
		t.Errorf("default clear: %q", got)
	}
	if m.DefaultRegion() != nil {
		t.Error("default region should be cleared")
	}
	if saves != 3 {
		t.Errorf("saves = %d, want 3 (each change saves)", saves)
	}
}

func TestRegionCLIPutAllowsFloodOnExisting(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #us", nil)
	runCLI(m, "denyf us", nil)
	runCLI(m, "put #us", nil)
	if m.FindByName("us").Flags&RegionDenyFlood != 0 {
		t.Error("put should allow flood on an existing region too")
	}
}

func TestRegionCLIDef(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #eu", nil)
	runCLI(m, "denyf eu", nil)
	got := runCLI(m, "def na us|na ca", nil)
	na, us, ca := m.FindByName("na"), m.FindByName("us"), m.FindByName("ca")
	if na == nil || us == nil || ca == nil {
		t.Fatalf("def did not create the regions: %q", got)
	}
	// us goes under na, then the jump puts the cursor back on na for ca.
	if na.Parent != 0 || us.Parent != na.ID || ca.Parent != na.ID {
		t.Errorf("parents: na=%d us=%d ca=%d, na id %d", na.Parent, us.Parent, ca.Parent, na.ID)
	}
	if na.Flags|us.Flags|ca.Flags != 0 {
		t.Error("def should allow flood on every region it names")
	}
	if got != strings.TrimRight(m.ExportString(), "\n") {
		t.Errorf("def reply = %q, want the map export", got)
	}
	for line, want := range map[string]string{
		"def":           "Err - empty def",
		"def |na":       "Err - empty name",
		"def x|":        "Err - empty jump",
		"def y|nowhere": "Err - unknown jump: nowhere",
		"def a.b":       "Err - put failed: a.b",
	} {
		if got := runCLI(m, line, nil); got != want {
			t.Errorf("%q = %q, want %q", line, got, want)
		}
	}
	if m.FindByName("eu").Flags&RegionDenyFlood == 0 {
		t.Error("def changed a region it didn't name")
	}
}

func TestRegionLoad(t *testing.T) {
	m := NewRegionMap(nil)
	runCLI(m, "put #old", nil)
	runCLI(m, "put #keep", nil)
	runCLI(m, "default keep", nil)
	runCLI(m, "home keep", nil)
	runCLI(m, "denyf keep", nil)
	keep := *m.FindByName("keep")

	l := m.StartLoad()
	for _, line := range []string{" na F", "  us", "  keep F", "   deep F", "      skipped"} {
		if reply, done := l.Line(line); reply != "" || done {
			t.Fatalf("line %q replied %q, done %v", line, reply, done)
		}
	}
	if m.FindByName("na") != nil {
		t.Fatal("the map changed before the load ended")
	}
	if reply, done := l.Line("  "); !done || reply != "OK - loaded 4 regions" {
		t.Fatalf("end = %q, %v", reply, done)
	}
	na, us, k, deep := m.FindByName("na"), m.FindByName("us"), m.FindByName("keep"), m.FindByName("deep")
	if na == nil || us == nil || k == nil || deep == nil || m.FindByName("old") != nil {
		t.Fatalf("loaded map:\n%s", m.ExportString())
	}
	if us.Parent != na.ID || k.Parent != na.ID || deep.Parent != k.ID {
		t.Error("indentation did not set the parents")
	}
	if na.Flags != 0 || us.Flags != RegionDenyFlood {
		t.Errorf("flags na=%d us=%d, want F to allow flood and its absence to deny", na.Flags, us.Flags)
	}
	if k.ID != keep.ID || k.Flags != keep.Flags {
		t.Errorf("existing region = %+v, want its old id and flags %+v", *k, keep)
	}
	if def := m.DefaultRegion(); def == nil || def.Name != "keep" {
		t.Errorf("default region = %v, want it kept", def)
	}
	if home := m.HomeRegion(); home == nil || home.Name != "keep" {
		t.Errorf("home region = %v, want it kept", home)
	}
}
