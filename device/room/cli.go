package room

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/router"
)

// executeCLI dispatches a CLI command string and returns the reply text.
// Returns "" for no reply.
func (s *Server) executeCLI(cmd string) string {
	// Config get/set access is serialized under s.mu (the command handlers use
	// their own thread-safe stores, so the broader lock is harmless).
	// Firmware v1.18 intercepts just this form; "set repeat off" and
	// "get repeat" still reach the repeat key.
	if strings.HasPrefix(strings.TrimLeft(cmd, " "), "set repeat on") {
		return "ERR - " + errRepeatDeprecated.Error()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cli.Execute(cmd)
}

// errRepeatDeprecated is firmware's refusal to turn on repeat for a room server.
var errRepeatDeprecated = errors.New("repeat now deprecated")

// errPasswordClash refuses an admin password equal to the guest password, or the
// reverse: the admin password is checked first at login, so guests would get
// admin. Firmware v1.19's CommonCLI.
var errPasswordClash = errors.New("admin and guest passwords must differ")

// ExecuteCLI runs a raw CLI command line against the room server's dispatcher
// and returns the reply text, exactly as a remote admin command would, but
// without the ACL check or the companion "NN|" correlation prefix. Unlike the
// repeater's equivalent, it is serialized under the server lock (like the
// over-the-air path), so a local console bridge may drive it concurrently with
// remote admin CLI. Returns "" for commands that produce no reply.
func (s *Server) ExecuteCLI(cmd string) string {
	return s.executeCLI(cmd)
}

// SetConfig applies a CLI config key programmatically, firing OnSettingChanged
// (like a remote admin "set key value"). Returns cli.ErrUnknownKey for an
// unknown or read-only key, or the key's validation error.
func (s *Server) SetConfig(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cli.Set(key, value)
}

// LoadConfig applies a persisted config key WITHOUT firing OnSettingChanged. Use
// it at startup to restore settings loaded from your own store.
func (s *Server) LoadConfig(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cli.Load(key, value)
}

// GetConfig returns the current value of a CLI config key.
func (s *Server) GetConfig(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cli.Get(key)
}

// buildCLI constructs the room server's shared CLI dispatcher: config keys plus
// role-specific commands. Called once from NewServer.
func (s *Server) buildCLI() *cli.Dispatcher {
	d := cli.New()

	// --- Config keys ---
	d.Key("name", cli.ConfigKey{
		Get: func() string { return s.cfg.Name },
		Set: func(v string) error {
			if !codec.IsValidAdvertName(v) {
				return cli.ErrBadNameChars
			}
			s.cfg.Name = v
			if s.cfg.AppData != nil {
				s.cfg.AppData.Name = v
			}
			return nil
		},
	})
	d.Key("lat", cli.ConfigKey{
		Get: func() string {
			if s.cfg.Lat != nil {
				return fmt.Sprintf("%f", *s.cfg.Lat)
			}
			return "0.000000"
		},
		Set: func(v string) error {
			f, err := strconv.ParseFloat(normalizeNumber(v), 64)
			if err != nil {
				return errors.New("bad latitude")
			}
			s.cfg.Lat = &f
			if s.cfg.AppData != nil {
				s.cfg.AppData.Lat = &f
			}
			return nil
		},
	})
	d.Key("lon", cli.ConfigKey{
		Get: func() string {
			if s.cfg.Lon != nil {
				return fmt.Sprintf("%f", *s.cfg.Lon)
			}
			return "0.000000"
		},
		Set: func(v string) error {
			f, err := strconv.ParseFloat(normalizeNumber(v), 64)
			if err != nil {
				return errors.New("bad longitude")
			}
			s.cfg.Lon = &f
			if s.cfg.AppData != nil {
				s.cfg.AppData.Lon = &f
			}
			return nil
		},
	})
	d.Key("freq", cli.ConfigKey{
		Get: func() string { return s.cfg.RadioFreq },
		Set: func(v string) error { s.cfg.RadioFreq = v; return nil },
	})
	d.Key("bw", cli.ConfigKey{
		Get: func() string { return s.cfg.RadioBW },
		Set: func(v string) error { s.cfg.RadioBW = v; return nil },
	})
	d.Key("sf", cli.ConfigKey{
		Get: func() string { return s.cfg.RadioSF },
		Set: func(v string) error { s.cfg.RadioSF = v; return nil },
	})
	d.Key("cr", cli.ConfigKey{
		Get: func() string { return s.cfg.RadioCR },
		Set: func(v string) error { s.cfg.RadioCR = v; return nil },
	})
	d.Key("radio", cli.ConfigKey{
		Get: func() string {
			return strings.Join([]string{s.cfg.RadioFreq, s.cfg.RadioBW, s.cfg.RadioSF, s.cfg.RadioCR}, ",")
		},
		Set: s.setRadio,
	})
	d.Key("guest.password", cli.ConfigKey{
		Get: func() string { return s.cfg.GuestPassword },
		Set: func(v string) error {
			if v != "" && v == s.cfg.AdminPassword {
				return errPasswordClash
			}
			s.cfg.GuestPassword = v
			return nil
		},
	})
	d.Key("allow.read.only", cli.ConfigKey{
		Get: func() string {
			if s.cfg.AllowReadOnly {
				return "on"
			}
			return "off"
		},
		Set: func(v string) error {
			switch v {
			case "on":
				s.cfg.AllowReadOnly = true
			case "off":
				s.cfg.AllowReadOnly = false
			default:
				return errors.New("expected on/off")
			}
			return nil
		},
	})
	d.Key("path.hash.mode", cli.ConfigKey{
		Get: func() string { return fmt.Sprintf("%d", s.cfg.Router.GetPathHashMode()) },
		Set: func(v string) error {
			mode, err := strconv.ParseUint(v, 10, 8)
			if err != nil || mode > 2 {
				return errors.New("expected 0, 1, or 2")
			}
			s.cfg.Router.SetPathHashMode(uint8(mode))
			return nil
		},
	})
	d.Key("repeat", cli.ConfigKey{
		Get: func() string {
			if s.cfg.Router.GetForwardPackets() {
				return "on"
			}
			return "off"
		},
		Set: func(v string) error {
			if v != "off" {
				return errRepeatDeprecated
			}
			s.cfg.Router.SetForwardPackets(false)
			return nil
		},
	})
	d.Key("loop.detect", cli.ConfigKey{
		Get: func() string { return router.LoopDetectName(s.cfg.Router.GetLoopDetect()) },
		Set: func(v string) error {
			level, ok := router.ParseLoopDetectLevel(v)
			if !ok {
				return errors.New("expected off/minimal/moderate/strict")
			}
			s.cfg.Router.SetLoopDetect(level)
			return nil
		},
	})
	d.Key("flood.max", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(s.cfg.Router.GetMaxFloodHops()) },
		Set: func(v string) error { return setHops(v, s.cfg.Router.SetMaxFloodHops) },
	})
	d.Key("flood.max.advert", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(s.cfg.Router.GetMaxAdvertFloodHops()) },
		Set: func(v string) error { return setHops(v, s.cfg.Router.SetMaxAdvertFloodHops) },
	})
	d.Key("flood.max.unscoped", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(s.cfg.Router.GetMaxUnscopedFloodHops()) },
		Set: func(v string) error { return setHops(v, s.cfg.Router.SetMaxUnscopedFloodHops) },
	})
	af, dutyCycle := cli.AirtimeKeys(s.cfg.Router.GetAirtimeFactor, s.cfg.Router.SetAirtimeFactor)
	d.Key("af", af)
	d.Key("dutycycle", dutyCycle)
	d.Key("owner.info", cli.ConfigKey{
		Get: func() string { return s.cfg.OwnerInfo },
		Set: func(v string) error { s.cfg.OwnerInfo = v; return nil },
	})

	// Advert interval keys are only registered when the node wired scheduler
	// hooks (RoomNode does; a bare Server does not).
	if s.cfg.GetLocalAdvertInterval != nil && s.cfg.SetLocalAdvertInterval != nil {
		d.Key("advert.interval", cli.ConfigKey{
			Get: func() string { return strconv.Itoa(int(s.cfg.GetLocalAdvertInterval())) },
			Set: func(v string) error {
				iv, err := parseInterval(v)
				if err != nil {
					return err
				}
				s.cfg.SetLocalAdvertInterval(iv)
				return nil
			},
		})
	}
	if s.cfg.GetFloodAdvertInterval != nil && s.cfg.SetFloodAdvertInterval != nil {
		d.Key("flood.advert.interval", cli.ConfigKey{
			Get: func() string { return strconv.Itoa(int(s.cfg.GetFloodAdvertInterval())) },
			Set: func(v string) error {
				iv, err := parseInterval(v)
				if err != nil {
					return err
				}
				s.cfg.SetFloodAdvertInterval(iv)
				return nil
			},
		})
	}
	if send := s.cfg.SendAdvert; send != nil {
		d.Command("advert", func([]string) string { send(true); return "OK" })
		d.Command("advert.zerohop", func([]string) string { send(false); return "OK" })
	}
	if s.cfg.GetMultiAcks != nil && s.cfg.SetMultiAcks != nil {
		d.Key("multi.acks", cli.ConfigKey{
			Get: func() string { return strconv.Itoa(s.cfg.GetMultiAcks()) },
			Set: func(v string) error {
				acks, err := strconv.Atoi(v)
				if err != nil || acks < 0 {
					return errors.New("expected a non-negative number")
				}
				s.cfg.SetMultiAcks(acks)
				return nil
			},
		})
	}

	// --- Read-only keys ---
	d.Key("public.key", cli.ConfigKey{Get: func() string { return hex.EncodeToString(s.cfg.PublicKey[:]) }})
	d.Key("role", cli.ConfigKey{Get: func() string { return "room_server" }})
	d.Key("bootloader.ver", cli.ConfigKey{Get: func() string {
		if s.cfg.BootloaderVersion != "" {
			return s.cfg.BootloaderVersion
		}
		return "ERROR: unsupported"
	}})
	// "get acl" dumps the client table.
	d.Key("acl", cli.ConfigKey{Get: func() string { return s.cliACL() }})

	// --- Commands ---
	d.Command("clock", func(args []string) string { return s.cliClock(args) })
	d.Command("time", func(args []string) string { return cli.SetClock(s.cfg.OnSetClock, args) })
	d.Command("reboot", func([]string) string { return cli.Reboot(s.cfg.OnReboot) })
	// Firmware matches "ver" as a 3-char prefix, so "ver" and "version" both hit
	// the same handler. Register both explicitly since our dispatcher matches the
	// full command word.
	d.Command("ver", func([]string) string { return s.cliVer() })
	d.Command("version", func([]string) string { return s.cliVer() })
	d.Command("password", func(args []string) string { return s.cliPassword(args) })
	d.Command("setperm", func(args []string) string { return s.cliSetPerm(args) })
	d.Command("region", func(args []string) string { return s.cliRegion(args) })
	d.Command("stats-packets", func([]string) string { return s.cfg.Router.Counters().Snapshot().String() })
	d.Command("stats-core", func([]string) string { return s.cliStatsCore() })
	d.Command("stats-radio", func([]string) string { return "unsupported" })
	d.Command("clear", func(args []string) string {
		if len(args) >= 1 && args[0] == "stats" {
			return s.cliClearStats()
		}
		return "Unknown command"
	})

	if s.cfg.OnSettingChanged != nil {
		d.AfterSet(s.cfg.OnSettingChanged)
	}
	if s.cfg.CLIHandler != nil {
		d.Fallback(s.cfg.CLIHandler)
	}

	return d
}

// --- Individual command implementations ---

func (s *Server) cliClock([]string) string {
	// "clock" and "clock sync" both just report the current time. We never let a
	// remote client override our clock here (the host clock is authoritative);
	// setting is opt-in via the "time <epoch>" command and OnSetClock.
	t := time.Unix(int64(s.cfg.Clock.GetCurrentTime()), 0).UTC()
	return fmt.Sprintf("%02d:%02d - %02d/%02d/%04d UTC",
		t.Hour(), t.Minute(), t.Day(), t.Month(), t.Year())
}

// cliRegion handles "region ..." admin commands against the Router's RegionMap.
// Requires a RegionMap to be configured on the Router; "region save" persistence
// requires OnRegionsChanged. Edits assume packet handling is serialized (the
// RegionMap is not internally synchronized with the router's receive path).
func (s *Server) cliRegion(args []string) string {
	if s.cfg.Router == nil {
		return "Err - regions not enabled"
	}
	rm := s.cfg.Router.RegionMap()
	if rm == nil {
		return "Err - regions not enabled"
	}

	var save func() error
	if s.cfg.OnRegionsChanged != nil {
		save = func() error { return s.cfg.OnRegionsChanged(rm.MarshalBinary()) }
	}
	reply := rm.HandleCLICommand(args, save)
	s.cfg.Router.RefreshDefaultScope()
	return reply
}

func (s *Server) cliVer() string {
	if s.cfg.Version != "" {
		return s.cfg.Version
	}
	return cli.FormatVersion("", s.cfg.FirmwareBuildDate)
}

// cliStatsCore reports node-level counters: table sizes.
func (s *Server) cliStatsCore() string {
	return fmt.Sprintf("clients=%d posts=%d", s.cfg.Clients.Count(), s.cfg.Posts.Count())
}

// parseInterval parses an advert interval byte in firmware units (0-255).
func parseInterval(v string) (uint8, error) {
	iv, err := strconv.ParseUint(v, 10, 8)
	if err != nil {
		return 0, errors.New("expected a number 0-255")
	}
	return uint8(iv), nil
}

// setHops parses a hop count of 0 to 64 and applies it via set. As in firmware,
// 0 stops the matching floods from being forwarded at all.
func setHops(v string, set func(int)) error {
	hops, err := strconv.Atoi(v)
	if err != nil || hops < 0 {
		return errors.New("expected a non-negative number")
	}
	if hops > codec.MaxPathSize {
		return errors.New("max 64")
	}
	set(hops)
	return nil
}

// cliACL dumps the client table, one client per line as "<id> perms=<n>".
func (s *Server) cliACL() string {
	var b strings.Builder
	s.cfg.Clients.ForEach(func(c *ClientInfo) bool {
		fmt.Fprintf(&b, "%s perms=%d\n", c.ID.String()[:12], c.Permissions)
		return true
	})
	if b.Len() == 0 {
		return "(no clients)"
	}
	return strings.TrimRight(b.String(), "\n")
}

// cliPassword changes the admin password. Firmware's "password" command sets the
// admin password used for subsequent logins.
func (s *Server) cliPassword(args []string) string {
	if len(args) < 1 {
		return "Error: usage: password <new>"
	}
	if args[0] == s.cfg.GuestPassword {
		return "Error: " + errPasswordClash.Error()
	}
	s.cfg.AdminPassword = args[0]
	return "OK"
}

// setRadio handles "set radio freq,bw,sf,cr" with firmware's range checks
// (CommonRadioPrefs::handleCommand).
func (s *Server) setRadio(v string) error {
	if _, _, _, _, ok := cli.ParseRadio(v); !ok {
		return errors.New("invalid radio params")
	}
	parts := strings.Split(v, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	s.cfg.RadioFreq, s.cfg.RadioBW, s.cfg.RadioSF, s.cfg.RadioCR = parts[0], parts[1], parts[2], parts[3]
	return nil
}

func (s *Server) cliSetPerm(args []string) string {
	key, perm, errMsg := acl.ParseSetPerm(args)
	if errMsg != "" {
		return errMsg
	}

	// Firmware ClientACL::applyPermissions: the guest role deletes the client
	// (a key prefix will do), any other role adds or updates it (full key only).
	var matched *ClientInfo
	s.cfg.Clients.ForEach(func(c *ClientInfo) bool {
		if matchesPubKeyPrefix(c.ID[:], key) {
			matched = c
			return false
		}
		return true
	})
	if perm&codec.PermACLRoleMask == codec.PermACLGuest {
		if matched == nil {
			return "Err - invalid params"
		}
		_ = s.cfg.Clients.RemoveClient(matched.ID)
		s.log.Info("client removed", "peer", matched.ID.String())
		return "OK"
	}
	if len(key) < len(core.MeshCoreID{}) {
		return "Err - invalid params"
	}
	if matched != nil {
		matched.Permissions = perm
		_ = s.cfg.Clients.UpdateClient(matched)
	} else if _, err := s.cfg.Clients.AddClient(&ClientInfo{Client: acl.Client{
		ID: core.MeshCoreID(key), Permissions: perm, OutPathLen: acl.PathUnknown,
	}}); err != nil {
		return "Err - invalid params"
	}
	s.log.Info("permissions updated", "peer", core.MeshCoreID(key).String(), "perms", perm)
	return "OK"
}

// StatsResetter is an optional interface that StatsProviders can implement
// to support the "clear stats" CLI command.
type StatsResetter interface {
	ResetStats()
}

func (s *Server) cliClearStats() string {
	if s.cfg.Stats == nil {
		return "OK"
	}
	if resetter, ok := s.cfg.Stats.(StatsResetter); ok {
		resetter.ResetStats()
	}
	return "OK"
}

// normalizeNumber replaces Unicode minus sign (U+2212) with ASCII hyphen-minus.
// Mobile apps sometimes send typographic characters in numeric input.
func normalizeNumber(s string) string {
	return strings.ReplaceAll(s, "\u2212", "-")
}

// matchesPubKeyPrefix returns true if fullKey starts with the given prefix.
func matchesPubKeyPrefix(fullKey, prefix []byte) bool {
	if len(prefix) > len(fullKey) {
		return false
	}
	for i, b := range prefix {
		if fullKey[i] != b {
			return false
		}
	}
	return true
}
