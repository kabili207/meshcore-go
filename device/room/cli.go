package room

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/router"
)

// executeCLI dispatches a CLI command string, received with the given sender
// timestamp (0 from the local console), and returns the reply text. Returns ""
// for no reply.
func (s *Server) executeCLI(senderTimestamp uint32, cmd string) string {
	if reply, ok := s.captureCLI(senderTimestamp, cmd); ok {
		return reply
	}
	cmd = strings.TrimLeft(cmd, " ")
	// Firmware v1.18 intercepts just this form; "set repeat off" and
	// "get repeat" still reach the repeat key.
	if strings.HasPrefix(cmd, "set repeat on") {
		return "ERR - " + errRepeatDeprecated.Error()
	}
	// Storing a post takes s.mu itself.
	if msg, ok := strings.CutPrefix(cmd, "room.post"); ok {
		msg = strings.TrimLeft(msg, " ")
		if msg == "" {
			return "ERR empty message"
		}
		s.storePost(s.cfg.PublicKey, msg)
		return "OK"
	}
	// Config get/set access is serialized under s.mu (the command handlers use
	// their own thread-safe stores, so the broader lock is harmless).
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cli.ExecuteFrom(senderTimestamp, cmd)
}

// captureCLI feeds cmd, untouched, to an active capture such as "region load".
func (s *Server) captureCLI(senderTimestamp uint32, cmd string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cli.Capturing() {
		return "", false
	}
	return s.cli.ExecuteFrom(senderTimestamp, cmd), true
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
	return s.executeCLI(0, cmd)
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
	cli.HardwareKeys(d)
	d.Key("advert.loc", cli.AdvertLocKey(s.AdvertLocation,
		func(p advert.LocationPolicy) { s.advertLoc.Store(uint32(p)) }))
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
		// As in firmware, anything but "on" turns it off.
		Set: func(v string) error {
			s.cfg.AllowReadOnly = strings.HasPrefix(v, "on")
			return nil
		},
	})
	d.Key("owner.info", cli.OwnerInfoKey(&s.cfg.OwnerInfo))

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
		d.Command("advert", func([]string) string { send(true); return "OK - Advert sent" })
		d.Command("advert.zerohop", func([]string) string { send(false); return "OK - zerohop advert sent" })
	}
	if s.cfg.GetMultiAcks != nil && s.cfg.SetMultiAcks != nil {
		d.Key("multi.acks", cli.MultiAcksKey(s.cfg.GetMultiAcks, s.cfg.SetMultiAcks))
	}

	// --- Read-only keys ---
	d.Key("public.key", cli.ConfigKey{Get: func() string { return strings.ToUpper(hex.EncodeToString(s.cfg.PublicKey[:])) }})
	d.Key("role", cli.ConfigKey{Get: func() string { return "room_server" }})
	d.Key("bootloader.ver", cli.ConfigKey{Get: func() string {
		if s.cfg.BootloaderVersion != "" {
			return "> " + s.cfg.BootloaderVersion
		}
		return "Error: unsupported"
	}, Raw: true})
	// "get acl" dumps the client table.
	d.Key("acl", cli.ConfigKey{Get: func() string { return s.cliACL() }, Raw: true, SerialOnly: true})

	// --- Commands ---
	d.Handle("clock", func(c cli.Call) string {
		now := s.cfg.Clock.GetCurrentTime()
		if c.Rest == "sync" || strings.HasPrefix(c.Rest, "sync ") {
			return cli.ClockSync(now, c.SenderTimestamp, s.cfg.OnSetClock)
		}
		return cli.FormatClock(now)
	})
	d.Handle("time", func(c cli.Call) string {
		return cli.SetTime(s.cfg.Clock.GetCurrentTime(), s.cfg.OnSetClock, c.Rest)
	})
	d.Command("reboot", func([]string) string { return cli.Reboot(s.cfg.OnReboot) })
	// Firmware matches "ver" as a 3-char prefix, so "ver" and "version" both hit
	// the same handler. Register both explicitly since our dispatcher matches the
	// full command word.
	d.Command("board", func([]string) string { return cmp.Or(s.cfg.Model, "meshcore-go") })
	d.Command("ver", func([]string) string { return s.cliVer() })
	d.Command("version", func([]string) string { return s.cliVer() })
	d.Command("setperm", func(args []string) string { return s.cliSetPerm(args) })
	d.Command("region", func(args []string) string {
		if len(args) > 0 && args[0] == "load" {
			return cli.RegionLoadCommand(d, s.cfg.Router)
		}
		return cli.RegionCommand(s.cfg.Router, s.cfg.OnRegionsChanged, args)
	})
	serialOnly := func(name string, fn func() string) {
		d.Handle(name, func(c cli.Call) string {
			if c.Remote() {
				return "Unknown command"
			}
			return fn()
		})
	}
	serialOnly("stats-packets", func() string { return s.cfg.Router.Counters().Snapshot().String() })
	serialOnly("stats-core", s.cliStatsCore)
	serialOnly("stats-radio", func() string { return "unsupported" })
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
	if !acl.ApplyPermissions(s.cfg.Clients, key, perm) {
		return "Err - invalid params"
	}
	s.syncPeers()
	s.log.Info("permissions updated", "peer", hex.EncodeToString(key), "perms", perm)
	return "OK"
}

// StatsResetter is an optional interface that StatsProviders can implement
// to support the "clear stats" CLI command.
type StatsResetter interface {
	ResetStats()
}

func (s *Server) cliClearStats() string {
	if resetter, ok := s.cfg.Stats.(StatsResetter); ok {
		resetter.ResetStats()
	}
	return "(OK - stats reset)"
}
