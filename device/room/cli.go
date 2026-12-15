package room

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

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
	cli.IdentityKeys(d, s.cfg.AppData)
	if r := s.cfg.Router; r != nil {
		cli.RouterKeys(d, r)
		s.radioPartKeys(d, r)
		d.Key("repeat", cli.ConfigKey{
			Get: func() string {
				if r.GetForwardPackets() {
					return "on"
				}
				return "off"
			},
			Set: func(v string) error {
				if v != "off" {
					return errRepeatDeprecated
				}
				r.SetForwardPackets(false)
				return nil
			},
		})
	}
	cli.PasswordKeys(d, cli.Passwords{Admin: &s.cfg.AdminPassword, Guest: &s.cfg.GuestPassword, ReadOnly: &s.cfg.ReadOnlyPassword})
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
	d.Key("owner.info", cli.ConfigKey{
		Get: func() string { return s.cfg.OwnerInfo },
		Set: func(v string) error { s.cfg.OwnerInfo = v; return nil },
	})

	// Advert interval keys are only registered when the node wired scheduler
	// hooks (RoomNode does; a bare Server does not).
	if s.cfg.GetLocalAdvertInterval != nil && s.cfg.SetLocalAdvertInterval != nil &&
		s.cfg.GetFloodAdvertInterval != nil && s.cfg.SetFloodAdvertInterval != nil {
		local, flood := cli.AdvertIntervalKeys(s.cfg.GetLocalAdvertInterval, s.cfg.SetLocalAdvertInterval,
			s.cfg.GetFloodAdvertInterval, s.cfg.SetFloodAdvertInterval)
		d.Key("advert.interval", local)
		d.Key("flood.advert.interval", flood)
	}
	if send := s.cfg.SendAdvert; send != nil {
		d.Command("advert", func([]string) string { send(true); return "OK" })
		d.Command("advert.zerohop", func([]string) string { send(false); return "OK" })
	}
	if s.cfg.GetMultiAcks != nil && s.cfg.SetMultiAcks != nil {
		d.Key("multi.acks", cli.MultiAcksKey(s.cfg.GetMultiAcks, s.cfg.SetMultiAcks))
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
	// "clock sync" just reports the time too: the host clock is authoritative,
	// and setting it is opt-in through "time <epoch>" and OnSetClock.
	d.Command("clock", func([]string) string { return cli.FormatClock(s.cfg.Clock.GetCurrentTime()) })
	d.Command("time", func(args []string) string { return cli.SetClock(s.cfg.OnSetClock, args) })
	d.Command("reboot", func([]string) string { return cli.Reboot(s.cfg.OnReboot) })
	// Firmware matches "ver" as a 3-char prefix, so "ver" and "version" both hit
	// the same handler. Register both explicitly since our dispatcher matches the
	// full command word.
	d.Command("ver", func([]string) string { return s.cliVer() })
	d.Command("version", func([]string) string { return s.cliVer() })
	d.Command("setperm", func(args []string) string { return s.cliSetPerm(args) })
	d.Command("region", func(args []string) string {
		return cli.RegionCommand(s.cfg.Router, s.cfg.OnRegionsChanged, args)
	})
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

// radioPartKeys registers freq, bw, sf and cr, which set one radio parameter
// at a time. Firmware has only "radio", and "freq" over serial; these stay for
// apps that saved them before the room's radio reached the router.
func (s *Server) radioPartKeys(d *cli.Dispatcher, r *router.Router) {
	part := func(get func(p router.RadioParams) string, set func(p *router.RadioParams, v string) bool) cli.ConfigKey {
		return cli.ConfigKey{
			Get: func() string { return get(r.Radio()) },
			Set: func(v string) error {
				p := r.Radio()
				if !set(&p, v) {
					return errors.New("invalid radio params")
				}
				r.SetRadio(p)
				return nil
			},
		}
	}
	d.Key("freq", part(
		func(p router.RadioParams) string { return cli.Ftoa(float32(p.FrequencyMHz)) },
		func(p *router.RadioParams, v string) bool {
			f, err := strconv.ParseFloat(v, 64)
			p.FrequencyMHz = f
			return err == nil && f >= 150 && f <= 2500
		}))
	d.Key("bw", part(
		func(p router.RadioParams) string { return cli.Ftoa3(float32(p.BandwidthKHz)) },
		func(p *router.RadioParams, v string) bool {
			f, err := strconv.ParseFloat(v, 64)
			p.BandwidthKHz = f
			return err == nil && f >= 7 && f <= 500
		}))
	d.Key("sf", part(
		func(p router.RadioParams) string { return strconv.Itoa(int(p.SpreadingFactor)) },
		func(p *router.RadioParams, v string) bool {
			n, err := strconv.ParseUint(v, 10, 8)
			p.SpreadingFactor = uint8(n)
			return err == nil && n >= 5 && n <= 12
		}))
	d.Key("cr", part(
		func(p router.RadioParams) string { return strconv.Itoa(int(p.CodingRate)) },
		func(p *router.RadioParams, v string) bool {
			n, err := strconv.ParseUint(v, 10, 8)
			p.CodingRate = uint8(n)
			return err == nil && n >= 5 && n <= 8
		}))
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
