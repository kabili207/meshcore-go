package router

import (
	"fmt"
	"strings"
)

// maxLoadDepth is how deep a "region load" tree can nest, as in firmware's
// eight-entry load stack: an indent of 1 to 7 spaces.
const maxLoadDepth = 8

// RegionLoad is a "region load" session. It builds a new map from indented
// lines, one region per line, and replaces the map's regions when a blank
// line ends it. A region keeps its id and flags when its name already exists;
// a new one allows flood only when its line has an "F" after the name.
type RegionLoad struct {
	dst   *RegionMap
	tmp   *RegionMap
	stack [maxLoadDepth]uint16
	set   [maxLoadDepth]bool
}

// StartLoad begins a "region load" session on m.
func (m *RegionMap) StartLoad() *RegionLoad {
	tmp := NewRegionMap(m.store)
	tmp.nextID = m.nextID
	l := &RegionLoad{dst: m, tmp: tmp}
	l.set[0] = true // the wildcard, id 0
	return l
}

// Line feeds one line of the session. It reports done, with firmware's reply,
// on the blank line that ends it; other lines get no reply. Lines it can't
// place, such as one with no parent at the indent above, are skipped.
func (l *RegionLoad) Line(line string) (reply string, done bool) {
	if strings.TrimSpace(line) == "" {
		l.finish()
		return fmt.Sprintf("OK - loaded %d regions", l.dst.Count()), true
	}
	name := strings.TrimLeft(line, " ")
	indent := len(line) - len(name)
	end := 0
	for end < len(name) && IsNameChar(name[end]) {
		end++
	}
	flood := strings.Contains(name[end:], "F")
	name = name[:end]
	if indent < 1 || indent >= maxLoadDepth || name == "" || !l.set[indent-1] {
		return "", false
	}
	var id uint16
	old := l.dst.FindByName(name)
	if old != nil {
		id = old.ID
	}
	r := l.tmp.PutRegion(name, l.stack[indent-1], id)
	if r == nil {
		return "", false
	}
	switch {
	case old != nil:
		r.Flags = old.Flags
	case flood:
		r.Flags = 0
	default:
		r.Flags = RegionDenyFlood
	}
	l.stack[indent], l.set[indent] = r.ID, true
	return "", false
}

// finish replaces the map's regions with the loaded ones. Firmware's load also
// resets the home and default regions and the wildcard's flags, which looks
// unintended; they carry over here while their region survives the load.
func (l *RegionLoad) finish() {
	m := l.dst
	m.regions = append(m.regions[:0], l.tmp.regions...)
	m.nextID = max(m.nextID, l.tmp.nextID)
	if m.FindByID(m.homeID) == nil {
		m.homeID = 0
	}
	if m.defaultID != 0 && m.FindByID(m.defaultID) == nil {
		m.defaultID = 0
	}
}

// defineRegions runs firmware's "region def" over the tokens after "def".
// Each token names a region under the previous one, starting from the
// wildcard. "name|jump" (or "name,jump") puts name there, then continues
// from the existing region jump instead. Every region named allows flood.
func (m *RegionMap) defineRegions(tokens []string) string {
	if len(tokens) == 0 {
		return "Err - empty def"
	}
	cursor := uint16(0)
	for _, tok := range tokens {
		name, jump, hasJump := tok, "", false
		if i := strings.IndexAny(tok, "|,"); i >= 0 {
			name, jump, hasJump = tok[:i], tok[i+1:], true
		}
		if name == "" {
			return "Err - empty name"
		}
		if hasJump && jump == "" {
			return "Err - empty jump"
		}
		r := m.PutRegion(name, cursor, 0)
		if r == nil {
			return "Err - put failed: " + name
		}
		r.Flags = 0
		cursor = r.ID
		if hasJump {
			j := m.FindByNamePrefix(jump)
			if j == nil {
				return "Err - unknown jump: " + jump
			}
			cursor = j.ID
		}
	}
	return strings.TrimRight(m.ExportString(), "\n")
}
