package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/event"
)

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
	cli.IdentityKeys(d, n.appData)
	cli.RouterKeys(d, r)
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
	local, flood := cli.AdvertIntervalKeys(
		n.advertSched.LocalInterval, func(iv uint8) { n.advertSched.UpdateIntervals(iv, n.advertSched.FloodInterval()) },
		n.advertSched.FloodInterval, func(iv uint8) { n.advertSched.UpdateIntervals(n.advertSched.LocalInterval(), iv) },
	)
	d.Key("advert.interval", local)
	d.Key("flood.advert.interval", flood)
	d.Key("multi.acks", cli.MultiAcksKey(n.base.GetExtraAckTransmits, n.base.SetExtraAckTransmits))
	d.Key("owner.info", cli.ConfigKey{
		Get: func() string { return n.cfg.OwnerInfo },
		Set: func(v string) error { n.cfg.OwnerInfo = v; return nil },
	})
	cli.PasswordKeys(d, cli.Passwords{Admin: &n.auth.AdminPassword, Guest: &n.auth.GuestPassword, ReadOnly: &n.auth.ReadOnlyPassword})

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
	d.Command("clock", func([]string) string { return cli.FormatClock(n.base.Clock().GetCurrentTime()) })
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
	d.Command("setperm", func(args []string) string { return n.cliSetPerm(args) })
	d.Command("region", func(args []string) string { return cli.RegionCommand(r, n.cfg.OnRegionsChanged, args) })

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
