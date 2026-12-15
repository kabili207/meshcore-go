// Package cli provides a shared command dispatcher for node roles that expose a
// text CLI (the room server and repeater). A role builds a Dispatcher, registers
// its config keys (get/set) and commands, and calls Execute on each received
// command line. This corresponds to the firmware's CommonCLI shared command set.
package cli

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrUnknownKey is returned by Set, Load, and Get for a key that is not
// registered, or (for Set/Load) is read-only.
var ErrUnknownKey = errors.New("unknown or read-only config key")

// FirmwareVersion is the MeshCore firmware version this library targets, reported
// by the "ver" CLI command when a role doesn't override it. It includes the
// leading "v" like the firmware's FIRMWARE_VERSION macro, because the phone apps
// parse this exact shape to gate which settings they let you edit.
const FirmwareVersion = "v1.19.0"

// FirmwareBuildDate is the build date of the firmware release FirmwareVersion
// names, for roles that report one without being given their own.
const FirmwareBuildDate = "3 Dec 2026"

// ErrBadNameChars rejects a node name containing a character firmware's
// CommonCLI refuses (see codec.IsValidAdvertName).
var ErrBadNameChars = errors.New("bad chars")

// ReplyDelay is how long a CLI reply waits before it is sent, matching
// firmware's CLI_REPLY_DELAY_MILLIS. It gives the requester's radio time to
// switch back to receive.
const ReplyDelay = 600 * time.Millisecond

// SplitReplyPrefix drops leading spaces from a command line, then splits off
// the optional "NN|" prefix a companion app adds so it can match replies to
// commands. The reply must start with the same prefix, as in firmware.
func SplitReplyPrefix(cmd string) (prefix, rest string) {
	cmd = strings.TrimLeft(cmd, " ")
	if len(cmd) > 4 && cmd[2] == '|' {
		return cmd[:3], cmd[3:]
	}
	return "", cmd
}

// ReplyTimestamp returns the timestamp for a CLI reply, given the caller's
// unique current time and the command's own timestamp. The apps' CLI view
// can't tell a reply from its command when the two match, so firmware bumps
// the reply by one in that case.
func ReplyTimestamp(now, commandTS uint32) uint32 {
	if now == commandTS {
		return now + 1
	}
	return now
}

// FormatVersion builds the firmware-style "ver" reply: "<version> (Build: <date>)".
// This matches the firmware's `sprintf(reply, "%s (Build: %s)", ...)` so the apps
// can parse it. version falls back to FirmwareVersion when empty; buildDate falls
// back to "unknown" so the "(Build: ...)" portion the apps look for is always
// present.
func FormatVersion(version, buildDate string) string {
	if version == "" {
		version = FirmwareVersion
	}
	if buildDate == "" {
		buildDate = "unknown"
	}
	return version + " (Build: " + buildDate + ")"
}

// ConfigKey is a get/set-able configuration value.
type ConfigKey struct {
	// Get returns the current value as a display string.
	Get func() string

	// Set applies a new value. Return a non-nil error to report failure; its
	// message is shown to the user prefixed with "Error: ". A nil Set makes the
	// key read-only (a "set" on it is treated as an unknown key).
	Set func(value string) error

	// AllowEmpty lets "set <key>" with no value call Set with "", for keys
	// that clear that way, like firmware's ro.password.
	AllowEmpty bool
}

// CommandFunc handles a command, receiving its whitespace-split arguments (the
// command word removed) and returning the reply text.
type CommandFunc func(args []string) string

// Dispatcher parses CLI command lines and routes them to registered config keys
// (via the built-in get/set commands) and commands.
type Dispatcher struct {
	keys     map[string]ConfigKey
	commands map[string]CommandFunc
	fallback func(cmd string) string
	afterSet func(key, value string)
}

// New creates an empty Dispatcher.
func New() *Dispatcher {
	return &Dispatcher{
		keys:     make(map[string]ConfigKey),
		commands: make(map[string]CommandFunc),
	}
}

// Key registers a config key. Returns the dispatcher for chaining.
func (d *Dispatcher) Key(name string, k ConfigKey) *Dispatcher {
	d.keys[name] = k
	return d
}

// Command registers a command handler. Returns the dispatcher for chaining.
func (d *Dispatcher) Command(name string, fn CommandFunc) *Dispatcher {
	d.commands[name] = fn
	return d
}

// Fallback sets a handler for command lines that match no registered command.
// It receives the full (trimmed) command line.
func (d *Dispatcher) Fallback(fn func(cmd string) string) *Dispatcher {
	d.fallback = fn
	return d
}

// AfterSet registers a hook called after any successful set.
func (d *Dispatcher) AfterSet(fn func(key, value string)) *Dispatcher {
	d.afterSet = fn
	return d
}

// HasKey reports whether a config key is registered.
func (d *Dispatcher) HasKey(name string) bool {
	_, ok := d.keys[name]
	return ok
}

// HasCommand reports whether a command is registered.
func (d *Dispatcher) HasCommand(name string) bool {
	_, ok := d.commands[name]
	return ok
}

// Execute parses and runs a command line, returning the reply text.
func (d *Dispatcher) Execute(cmd string) string {
	cmd = strings.TrimLeft(cmd, " ")
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return ""
	}

	switch parts[0] {
	case "get":
		if len(parts) < 2 {
			return "??: (missing key)"
		}
		if v, ok := d.Get(parts[1]); ok {
			return v
		}
		return "??: " + parts[1]
	case "set":
		if len(parts) < 2 {
			return "Error: missing value"
		}
		key := parts[1]
		if len(parts) < 3 && !d.keys[key].AllowEmpty {
			return "Error: missing value"
		}
		if err := d.Set(key, strings.Join(parts[2:], " ")); err != nil {
			if errors.Is(err, ErrUnknownKey) {
				return "??: " + key
			}
			return "Error: " + err.Error()
		}
		return "OK"
	}

	if fn, ok := d.commands[parts[0]]; ok {
		return fn(parts[1:])
	}
	if d.fallback != nil {
		return d.fallback(cmd)
	}
	return "Unknown command"
}

// SetClock implements a "time <epoch>" command: it parses an epoch-seconds
// argument and forwards it to cb. A transport-attached node normally has a
// better clock than a remote client, so cb is opt-in; when nil, the command
// reports "unsupported".
func SetClock(cb func(epoch uint32) error, args []string) string {
	if cb == nil {
		return "unsupported"
	}
	if len(args) < 1 {
		return "Error: usage: time <epoch>"
	}
	epoch, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return "Error: bad epoch"
	}
	if err := cb(uint32(epoch)); err != nil {
		return "Error: " + err.Error()
	}
	return "OK"
}

// Reboot implements a "reboot" command. cb runs in its own goroutine so the CLI
// reply is sent before the app acts on it. When cb is nil the command reports
// "unsupported".
func Reboot(cb func()) string {
	if cb == nil {
		return "unsupported"
	}
	go cb()
	return "OK"
}

// Get returns the current display value of a config key. ok is false if the key
// is not registered or is write-only.
func (d *Dispatcher) Get(key string) (value string, ok bool) {
	k, present := d.keys[key]
	if !present || k.Get == nil {
		return "", false
	}
	return k.Get(), true
}

// Set applies value to a config key and fires the AfterSet hook, exactly like a
// CLI "set". Use it for programmatic changes that should be persisted the same
// way CLI-driven changes are. Returns ErrUnknownKey for an unknown or read-only
// key, or the key's own validation error.
func (d *Dispatcher) Set(key, value string) error {
	return d.applySet(key, value, true)
}

// Load applies value to a config key WITHOUT firing the AfterSet hook. Use it to
// restore persisted settings at startup so they are not written straight back to
// the store they came from.
func (d *Dispatcher) Load(key, value string) error {
	return d.applySet(key, value, false)
}

func (d *Dispatcher) applySet(key, value string, fireAfterSet bool) error {
	k, ok := d.keys[key]
	if !ok || k.Set == nil {
		return ErrUnknownKey
	}
	if err := k.Set(value); err != nil {
		return err
	}
	if fireAfterSet && d.afterSet != nil {
		d.afterSet(key, value)
	}
	return nil
}
