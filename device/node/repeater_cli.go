package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
)

var errPasswordClash = errors.New("admin, guest and ro passwords must all differ")

// handleCLIMessage runs an admin CLI command received as a TXT_TYPE_CLI message
// and replies with the result. Non-admin senders and non-CLI text are ignored
// (firmware only accepts CLI from admin clients and sends no ACK).
func (n *RepeaterNode) handleCLIMessage(evt *event.TextMessageReceived) {
	if evt.TxtType != codec.TxtTypeCLI && evt.TxtType != codec.TxtTypeCLICommand {
		return
	}
	client := n.acl.GetClient(evt.From)
	if client == nil || !client.IsAdmin() {
		return
	}
	if n.cliEcho.Matches(codec.BuildTxtMsgContent(evt.Timestamp, evt.TxtType, evt.Attempt, evt.Message, nil)) {
		n.log.Debug("CLI text is our own reply, dropping", "peer", evt.From.String())
		return
	}
	// Firmware takes an equal timestamp as a retry: accepted, but not run again.
	if evt.Timestamp < client.LastTimestamp {
		n.log.Debug("CLI replay", "peer", evt.From.String(), "ts", evt.Timestamp)
		return
	}
	isRetry := evt.Timestamp == client.LastTimestamp
	client.LastTimestamp = evt.Timestamp
	client.LastActivity = n.base.Clock().GetCurrentTime()
	if isRetry {
		return
	}

	cmd := evt.Message
	// Strip the optional companion "NN|" prefix and reflect it in the reply so
	// the app can correlate command/response pairs.
	prefix := ""
	if len(cmd) > 4 && cmd[2] == '|' {
		prefix = cmd[:3]
		cmd = cmd[3:]
	}

	reply := n.cli.Execute(cmd)
	if reply == "" {
		return
	}
	ts := cli.ReplyTimestamp(n.base.Clock().GetCurrentTimeUnique(), evt.Timestamp)
	content := codec.BuildTxtMsgContent(ts, codec.TxtTypeCLI, 0, prefix+reply, nil)
	n.cliEcho.Note(content)
	rc := evt.Reply
	rc.Delay = cli.ReplyDelay
	if err := n.base.SendReply(rc, evt.From, codec.PayloadTypeTxtMsg, content); err != nil {
		n.log.Warn("failed to send CLI reply", "error", err)
	}
}

// buildCLI constructs the repeater's shared CLI dispatcher: config keys plus
// repeater commands. Called once from NewRepeater.
func (n *RepeaterNode) buildCLI() *cli.Dispatcher {
	d := cli.New()
	r := n.base.Router

	// --- Config keys ---
	d.Key("name", cli.ConfigKey{
		Get: func() string { return n.appData.Name },
		Set: func(v string) error {
			if !codec.IsValidAdvertName(v) {
				return cli.ErrBadNameChars
			}
			n.appData.Name = v
			return nil
		},
	})
	d.Key("lat", cli.ConfigKey{
		Get: func() string { return formatCoord(n.appData.Lat) },
		Set: func(v string) error { return setCoord(&n.appData.Lat, v, "bad latitude") },
	})
	d.Key("lon", cli.ConfigKey{
		Get: func() string { return formatCoord(n.appData.Lon) },
		Set: func(v string) error { return setCoord(&n.appData.Lon, v, "bad longitude") },
	})
	d.Key("path.hash.mode", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(int(r.GetPathHashMode())) },
		Set: func(v string) error {
			mode, err := strconv.ParseUint(v, 10, 8)
			if err != nil || mode > 2 {
				return errors.New("expected 0, 1, or 2")
			}
			r.SetPathHashMode(uint8(mode))
			return nil
		},
	})
	d.Key("loop.detect", cli.ConfigKey{
		Get: func() string { return router.LoopDetectName(r.GetLoopDetect()) },
		Set: func(v string) error {
			level, ok := router.ParseLoopDetectLevel(v)
			if !ok {
				return errors.New("expected off/minimal/moderate/strict")
			}
			r.SetLoopDetect(level)
			return nil
		},
	})
	d.Key("flood.max", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(r.GetMaxFloodHops()) },
		Set: func(v string) error { return setHops(v, r.SetMaxFloodHops) },
	})
	d.Key("repeat", cli.ConfigKey{
		Get: func() string { return onOff(r.GetForwardPackets()) },
		Set: func(v string) error {
			switch v {
			case "on":
				r.SetForwardPackets(true)
			case "off":
				r.SetForwardPackets(false)
			default:
				return errors.New("expected on/off")
			}
			return nil
		},
	})
	d.Key("flood.max.advert", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(r.GetMaxAdvertFloodHops()) },
		Set: func(v string) error { return setHops(v, r.SetMaxAdvertFloodHops) },
	})
	d.Key("flood.max.unscoped", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(r.GetMaxUnscopedFloodHops()) },
		Set: func(v string) error { return setHops(v, r.SetMaxUnscopedFloodHops) },
	})
	d.Key("advert.interval", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(int(n.advertSched.LocalInterval())) },
		Set: func(v string) error {
			iv, err := parseInterval(v)
			if err != nil {
				return err
			}
			n.advertSched.UpdateIntervals(iv, n.advertSched.FloodInterval())
			return nil
		},
	})
	d.Key("flood.advert.interval", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(int(n.advertSched.FloodInterval())) },
		Set: func(v string) error {
			iv, err := parseInterval(v)
			if err != nil {
				return err
			}
			n.advertSched.UpdateIntervals(n.advertSched.LocalInterval(), iv)
			return nil
		},
	})
	d.Key("multi.acks", cli.ConfigKey{
		Get: func() string { return strconv.Itoa(n.base.GetExtraAckTransmits()) },
		Set: func(v string) error {
			acks, err := strconv.Atoi(v)
			if err != nil || acks < 0 {
				return errors.New("expected a non-negative number")
			}
			n.base.SetExtraAckTransmits(acks)
			return nil
		},
	})
	d.Key("radio", cli.ConfigKey{
		Get: func() string {
			p := r.Radio()
			return fmt.Sprintf("%s,%s,%d,%d", cli.Ftoa(float32(p.FrequencyMHz)), cli.Ftoa3(float32(p.BandwidthKHz)), p.SpreadingFactor, p.CodingRate)
		},
		Set: func(v string) error {
			freq, bw, sf, cr, ok := cli.ParseRadio(v)
			if !ok {
				return errors.New("invalid radio params")
			}
			r.SetRadio(router.RadioParams{FrequencyMHz: freq, BandwidthKHz: bw, SpreadingFactor: sf, CodingRate: cr})
			return nil
		},
	})
	d.Key("freq", cli.ConfigKey{Get: func() string { return cli.Ftoa(float32(r.Radio().FrequencyMHz)) }})
	af, dutyCycle := cli.AirtimeKeys(r.GetAirtimeFactor, r.SetAirtimeFactor)
	d.Key("af", af)
	d.Key("dutycycle", dutyCycle)
	d.Key("txdelay", delayFactorKey(r.GetTxDelayFactor, r.SetTxDelayFactor))
	d.Key("direct.txdelay", delayFactorKey(r.GetDirectTxDelayFactor, r.SetDirectTxDelayFactor))
	d.Key("owner.info", cli.ConfigKey{
		Get: func() string { return n.cfg.OwnerInfo },
		Set: func(v string) error { n.cfg.OwnerInfo = v; return nil },
	})

	// --- Read-only keys ---
	d.Key("public.key", cli.ConfigKey{Get: func() string {
		pk := n.base.PublicKey()
		return hex.EncodeToString(pk[:])
	}})
	d.Key("role", cli.ConfigKey{Get: func() string { return "repeater" }})
	// "get acl" dumps the admin/guest client table.
	d.Key("acl", cli.ConfigKey{Get: func() string { return n.cliACL() }})

	// --- Commands ---
	// Firmware matches "ver" as a 3-char prefix, so "ver" and "version" both hit
	// the same handler. Register both explicitly since our dispatcher matches the
	// full command word.
	d.Command("ver", func([]string) string { return n.cliVer() })
	d.Command("version", func([]string) string { return n.cliVer() })
	d.Command("clock", func([]string) string {
		t := time.Unix(int64(n.base.Clock().GetCurrentTime()), 0).UTC()
		return fmt.Sprintf("%02d:%02d - %02d/%02d/%04d UTC",
			t.Hour(), t.Minute(), t.Day(), t.Month(), t.Year())
	})
	d.Command("time", func(args []string) string { return cli.SetClock(n.cfg.OnSetClock, args) })
	d.Command("reboot", func([]string) string { return cli.Reboot(n.cfg.OnReboot) })
	d.Command("advert", func([]string) string { n.advertSched.SendAfter(true, advert.CLIAdvertDelay); return "OK" })
	d.Command("advert.zerohop", func([]string) string {
		n.advertSched.SendAfter(false, advert.CLIAdvertDelay)
		return "OK"
	})
	d.Command("neighbors", func([]string) string { return n.cliNeighbors() })
	d.Command("neighbor.remove", func(args []string) string { return n.cliNeighborRemove(args) })
	d.Command("discover.neighbors", func([]string) string { n.SendNodeDiscover(); return "OK" })
	d.Command("stats-packets", func([]string) string { return r.Counters().Snapshot().String() })
	d.Command("stats-core", func([]string) string { return n.cliStatsCore() })
	d.Command("stats-radio", func([]string) string { return "unsupported" })
	d.Command("password", func(args []string) string {
		if len(args) < 1 {
			return "Error: usage: password <new>"
		}
		if args[0] == n.auth.GuestPassword || args[0] == n.auth.ReadOnlyPassword {
			return "Error: " + errPasswordClash.Error()
		}
		n.auth.AdminPassword = args[0]
		return "OK"
	})
	// Firmware v1.19 requires the three passwords to differ, since a login is
	// matched against them in order and a clash would hide the later role.
	d.Key("guest.password", cli.ConfigKey{
		Get: func() string { return n.auth.GuestPassword },
		Set: func(v string) error {
			if v != "" && (v == n.auth.AdminPassword || v == n.auth.ReadOnlyPassword) {
				return errPasswordClash
			}
			n.auth.GuestPassword = v
			return nil
		},
	})
	d.Key("ro.password", cli.ConfigKey{
		Get: func() string { return n.auth.ReadOnlyPassword },
		Set: func(v string) error {
			if v != "" && (v == n.auth.AdminPassword || v == n.auth.GuestPassword) {
				return errPasswordClash
			}
			n.auth.ReadOnlyPassword = v
			return nil
		},
		AllowEmpty: true,
	})
	d.Command("setperm", func(args []string) string { return n.cliSetPerm(args) })
	d.Command("region", func(args []string) string { return n.cliRegion(args) })

	if n.cfg.OnSettingChanged != nil {
		d.AfterSet(n.cfg.OnSettingChanged)
	}
	return d
}

// cliNeighbors lists the repeater's directly-heard neighbors newest-first.
func (n *RepeaterNode) cliVer() string {
	if n.cfg.Version != "" {
		return n.cfg.Version
	}
	return cli.FormatVersion("", n.cfg.FirmwareBuildDate)
}

func (n *RepeaterNode) cliNeighbors() string {
	nb := n.neighbors.snapshot(neighborOrderNewest)
	if len(nb) == 0 {
		return "(no neighbors)"
	}
	var b strings.Builder
	for _, e := range nb {
		fmt.Fprintf(&b, "%s snr=%.2f\n", e.id.String()[:12], float32(e.snr)/4.0)
	}
	return strings.TrimRight(b.String(), "\n")
}

// cliACL dumps the ACL client table, one client per line as "<id> perms=<n>".
func (n *RepeaterNode) cliACL() string {
	var b strings.Builder
	n.acl.ForEach(func(c *acl.Client) bool {
		fmt.Fprintf(&b, "%s perms=%d\n", c.ID.String()[:12], c.Permissions)
		return true
	})
	if b.Len() == 0 {
		return "(no clients)"
	}
	return strings.TrimRight(b.String(), "\n")
}

// cliStatsCore reports node-level counters: uptime and table sizes.
func (n *RepeaterNode) cliStatsCore() string {
	uptime := int(time.Since(n.startTime).Seconds())
	return fmt.Sprintf("uptime=%ds neighbors=%d clients=%d",
		uptime, n.neighbors.count(), n.acl.Count())
}

// cliNeighborRemove drops neighbors matching a public-key prefix.
func (n *RepeaterNode) cliNeighborRemove(args []string) string {
	if len(args) < 1 {
		return "Error: usage: neighbor.remove <pubkey-hex>"
	}
	prefix, err := hex.DecodeString(args[0])
	if err != nil || len(prefix) == 0 {
		return "ERR: bad pubkey"
	}
	removed := n.neighbors.remove(prefix)
	if removed == 0 {
		return "ERR: neighbor not found"
	}
	return "OK"
}

// cliSetPerm sets a client's permissions by public-key prefix.
func (n *RepeaterNode) cliSetPerm(args []string) string {
	key, perm, errMsg := acl.ParseSetPerm(args)
	if errMsg != "" {
		return errMsg
	}

	// Firmware ClientACL::applyPermissions: the guest role deletes the client
	// (a key prefix will do), any other role adds or updates it (full key only).
	var matched *acl.Client
	n.acl.ForEach(func(c *acl.Client) bool {
		if matchesPrefix(c.ID[:], key) {
			matched = c
			return false
		}
		return true
	})
	if perm&codec.PermACLRoleMask == codec.PermACLGuest {
		if matched == nil {
			return "Err - invalid params"
		}
		_ = n.acl.RemoveClient(matched.ID)
		return "OK"
	}
	if len(key) < len(core.MeshCoreID{}) {
		return "Err - invalid params"
	}
	if matched != nil {
		matched.Permissions = perm
		matched.Shared = false
		_ = n.acl.UpdateClient(matched)
		return "OK"
	}
	if _, err := n.acl.AddClient(&acl.Client{ID: core.MeshCoreID(key), Permissions: perm, OutPathLen: acl.PathUnknown}); err != nil {
		return "Err - invalid params"
	}
	return "OK"
}

// cliRegion runs a "region ..." subcommand against the Router's RegionMap.
func (n *RepeaterNode) cliRegion(args []string) string {
	r := n.base.Router
	if r == nil {
		return "Err - regions not enabled"
	}
	rm := r.RegionMap()
	if rm == nil {
		return "Err - regions not enabled"
	}
	var save func() error
	if n.cfg.OnRegionsChanged != nil {
		save = func() error { return n.cfg.OnRegionsChanged(rm.MarshalBinary()) }
	}
	reply := rm.HandleCLICommand(args, save)
	r.RefreshDefaultScope()
	return reply
}

func formatCoord(c *float64) string {
	if c != nil {
		return fmt.Sprintf("%f", *c)
	}
	return "0.000000"
}

func setCoord(dst **float64, value, errMsg string) error {
	f, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return errors.New(errMsg)
	}
	*dst = &f
	return nil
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

// parseInterval parses an advert interval byte (firmware units).
func parseInterval(v string) (uint8, error) {
	iv, err := strconv.ParseUint(v, 10, 8)
	if err != nil {
		return 0, errors.New("expected a number 0-255")
	}
	return uint8(iv), nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func matchesPrefix(full, prefix []byte) bool {
	if len(prefix) > len(full) {
		return false
	}
	for i, b := range prefix {
		if full[i] != b {
			return false
		}
	}
	return true
}

// delayFactorKey is a txdelay-style CLI key: a factor from 0 to 2, shown the way
// firmware prints floats.
func delayFactorKey(get func() float64, set func(float64)) cli.ConfigKey {
	return cli.ConfigKey{
		Get: func() string { return cli.Ftoa(float32(get())) },
		Set: func(v string) error {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(f) || f < 0 || f > 2 {
				return errors.New("must be 0-2")
			}
			set(f)
			return nil
		},
	}
}
