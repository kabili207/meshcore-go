package node

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/event"
)

// handleCLIMessage runs an admin CLI command and replies with the result.
// Firmware only takes CLI from admins. Plain text is legacy CLI, which gets an
// ACK as well.
func (n *RepeaterNode) handleCLIMessage(evt *event.TextMessageReceived) {
	if evt.TxtType != codec.TxtTypeCLI && evt.TxtType != codec.TxtTypeCLICommand && evt.TxtType != codec.TxtTypePlain {
		return
	}
	client := n.acl.GetClient(evt.From)
	if client == nil || !client.IsAdmin() {
		return
	}
	received := codec.BuildTxtMsgContent(evt.Timestamp, evt.TxtType, evt.Attempt, evt.Message, nil)
	if n.cliEcho.Matches(received) {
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
	if evt.TxtType == codec.TxtTypePlain {
		n.base.SendTextACK(evt.Reply, evt.From, crypto.ComputeAckHash(received, evt.From[:]))
	}
	if isRetry {
		return
	}

	prefix, cmd := "", evt.Message
	if !n.cli.Capturing() {
		prefix, cmd = cli.SplitReplyPrefix(cmd)
	}

	reply := n.cli.ExecuteFrom(evt.Timestamp, cmd)
	if reply == "" {
		return
	}
	ts := cli.ReplyTimestamp(n.base.Clock().GetCurrentTimeUnique(), evt.Timestamp)
	content := codec.BuildTxtMsgContent(ts, codec.TxtTypeCLI, 0, prefix+reply, nil)
	n.cliEcho.Note(content)
	rc := evt.Reply
	rc.Delay = cli.ReplyDelay
	rc.FloodPath = nil // firmware answers CLI with a text message, never a PATH return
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
	cli.IdentityKeys(d, n.appData)
	cli.HardwareKeys(d)
	d.Key("advert.loc", cli.AdvertLocKey(
		func() advert.LocationPolicy { return advert.LocationPolicy(n.advertLoc.Load()) },
		func(p advert.LocationPolicy) { n.advertLoc.Store(uint32(p)) }))
	cli.RouterKeys(d, r)
	d.Key("repeat", cli.ConfigKey{
		Get: func() string { return onOff(r.GetForwardPackets()) },
		// Firmware turns repeat off only for "off", and on for anything else.
		Set: func(v string) error {
			r.SetForwardPackets(!strings.HasPrefix(v, "off"))
			return nil
		},
		Reply: func() string {
			if r.GetForwardPackets() {
				return "OK - repeat is now ON"
			}
			return "OK - repeat is now OFF"
		},
	})
	local, flood := cli.AdvertIntervalKeys(
		n.advertSched.LocalInterval, func(iv uint8) { n.advertSched.UpdateIntervals(iv, n.advertSched.FloodInterval()) },
		n.advertSched.FloodInterval, func(iv uint8) { n.advertSched.UpdateIntervals(n.advertSched.LocalInterval(), iv) },
	)
	d.Key("advert.interval", local)
	d.Key("flood.advert.interval", flood)
	d.Key("multi.acks", cli.MultiAcksKey(n.base.GetExtraAckTransmits, n.base.SetExtraAckTransmits))
	d.Key("owner.info", cli.OwnerInfoKey(&n.cfg.OwnerInfo))
	cli.PasswordKeys(d, cli.Passwords{Admin: &n.auth.AdminPassword, Guest: &n.auth.GuestPassword, ReadOnly: &n.auth.ReadOnlyPassword})

	// --- Read-only keys ---
	d.Key("public.key", cli.ConfigKey{Get: func() string {
		pk := n.base.PublicKey()
		return strings.ToUpper(hex.EncodeToString(pk[:]))
	}})
	d.Key("role", cli.ConfigKey{Get: func() string { return "repeater" }})
	// "get acl" dumps the admin/guest client table.
	d.Key("acl", cli.ConfigKey{Get: func() string { return n.cliACL() }, Raw: true, SerialOnly: true})

	// --- Commands ---
	// Firmware matches "ver" as a 3-char prefix, so "ver" and "version" both hit
	// the same handler. Register both explicitly since our dispatcher matches the
	// full command word.
	d.Command("board", func([]string) string { return cmp.Or(n.cfg.Model, "meshcore-go") })
	d.Command("ver", func([]string) string { return n.cliVer() })
	d.Command("version", func([]string) string { return n.cliVer() })
	d.Handle("clock", func(c cli.Call) string {
		now := n.base.Clock().GetCurrentTime()
		if c.Rest == "sync" || strings.HasPrefix(c.Rest, "sync ") {
			return cli.ClockSync(now, c.SenderTimestamp, n.cfg.OnSetClock)
		}
		return cli.FormatClock(now)
	})
	d.Handle("time", func(c cli.Call) string {
		return cli.SetTime(n.base.Clock().GetCurrentTime(), n.cfg.OnSetClock, c.Rest)
	})
	d.Command("reboot", func([]string) string { return cli.Reboot(n.cfg.OnReboot) })
	d.Command("advert", func([]string) string {
		n.advertSched.SendAfter(true, advert.CLIAdvertDelay)
		return "OK - Advert sent"
	})
	d.Command("advert.zerohop", func([]string) string {
		n.advertSched.SendAfter(false, advert.CLIAdvertDelay)
		return "OK - zerohop advert sent"
	})
	d.Command("neighbors", func([]string) string { return n.cliNeighbors() })
	d.Command("neighbor.remove", func(args []string) string { return n.cliNeighborRemove(args) })
	d.Command("discover.neighbors", func(args []string) string {
		if len(args) > 0 {
			return "Err - discover.neighbors has no options"
		}
		n.SendNodeDiscover()
		return "OK - Discover sent"
	})
	serialOnly(d, "stats-packets", func() string { return r.Counters().Snapshot().String() })
	serialOnly(d, "stats-core", n.cliStatsCore)
	serialOnly(d, "stats-radio", func() string { return "unsupported" })
	d.Command("clear", func(args []string) string {
		if len(args) == 0 || args[0] != "stats" {
			return "Unknown command"
		}
		r.Counters().Reset()
		return "(OK - stats reset)"
	})
	d.Command("setperm", func(args []string) string { return n.cliSetPerm(args) })
	d.Command("region", func(args []string) string {
		if len(args) > 0 && args[0] == "save" {
			n.discoveryMod.Store(n.base.Clock().GetCurrentTime())
		}
		if len(args) > 0 && args[0] == "load" {
			return cli.RegionLoadCommand(d, r)
		}
		return cli.RegionCommand(r, n.cfg.OnRegionsChanged, args)
	})

	if n.cfg.OnSettingChanged != nil {
		d.AfterSet(n.cfg.OnSettingChanged)
	}
	return d
}

func (n *RepeaterNode) cliVer() string {
	if n.cfg.Version != "" {
		return n.cfg.Version
	}
	return cli.FormatVersion("", n.cfg.FirmwareBuildDate)
}

// cliNeighbors lists neighbors newest first, one "<id>:<secs ago>:<snr x4>"
// line each, until the reply passes firmware's 134-byte mark.
func (n *RepeaterNode) cliNeighbors() string {
	now := n.base.Clock().GetCurrentTime()
	var b strings.Builder
	for _, e := range n.neighbors.snapshot(neighborOrderNewest) {
		if b.Len() >= 134 {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%X:%d:%d", e.id[:4], now-e.heardTimestamp, e.snr)
	}
	if b.Len() == 0 {
		return "-none-"
	}
	return b.String()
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
	n.neighbors.remove(prefix)
	return "OK"
}

// cliSetPerm sets a client's permissions by public-key prefix.
func (n *RepeaterNode) cliSetPerm(args []string) string {
	key, perm, errMsg := acl.ParseSetPerm(args)
	if errMsg != "" {
		return errMsg
	}
	if !acl.ApplyPermissions(n.acl, key, perm) {
		return "Err - invalid params"
	}
	n.syncPeers()
	return "OK"
}

// serialOnly registers a command that firmware only runs from the local
// console. Over the mesh it is unknown.
func serialOnly(d *cli.Dispatcher, name string, fn func() string) {
	d.Handle(name, func(c cli.Call) string {
		if c.Remote() {
			return "Unknown command"
		}
		return fn()
	})
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
