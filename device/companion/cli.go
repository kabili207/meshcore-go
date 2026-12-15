package companion

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/event"
)

// runCLICmd handles CMD_RUN_CLI_COMMAND: [cmd][ASCII command]. The reply is
// always RESP_CODE_CLI_REPLY, never OK or ERR.
func (s *Server) runCLICmd(ss *session, payload []byte) error {
	if len(payload) < 3 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	return ss.send(serial.EncodeCLIReply(s.runCLI(string(payload[1:]))))
}

// handleRemoteCLI runs a TXT_TYPE_CLI_COMMAND from a contact allowed to use the
// CLI and sends the reply back as TXT_TYPE_CLI, as firmware's onCLICommandRecv
// does. It reports false when the message should go to the app instead.
func (s *Server) handleRemoteCLI(e *event.TextMessageReceived) bool {
	if e.TxtType != serial.TxtTypeCLICommand || (s.sendCLIReply == nil && s.sendDM == nil) {
		return false
	}
	ct := s.node.Contacts().GetByPubKey(e.From)
	if ct == nil || !ct.IsRemoteCLIAllowed() {
		return false
	}
	reply := s.runCLI(e.Message)
	if s.sendCLIReply != nil {
		if err := s.sendCLIReply(context.Background(), e.From, reply, e.Timestamp); err != nil {
			s.log.Warn("remote CLI reply failed", "to", e.From.String(), "error", err)
		}
		return true
	}
	// Fallback: SendDM takes neither a delay nor a timestamp, so wait here
	// (see cli.ReplyDelay). The reply may share the command's timestamp.
	time.AfterFunc(s.cliReplyDelay, func() {
		if _, err := s.sendDM(context.Background(), e.From, reply, serial.TxtTypeCLI, 0, nil); err != nil {
			s.log.Warn("remote CLI reply failed", "to", e.From.String(), "error", err)
		}
	})
	return true
}

// runCLI executes a companion CLI command line and returns the reply, matching
// the strings firmware's MyMesh::handleCommand produces. Radio and power
// commands that need hardware report "Unknown command", as firmware does for
// anything it doesn't handle.
func (s *Server) runCLI(command string) string {
	// Firmware reads the command as a C string, so it ends at a NUL.
	command, _, _ = strings.Cut(command, "\x00")
	prefix, command := cli.SplitReplyPrefix(command)
	reply, ok := s.cliCommand(command)
	if !ok {
		reply = "Unknown command"
	}
	return prefix + reply
}

func (s *Server) cliCommand(command string) (string, bool) {
	switch {
	case strings.HasPrefix(command, "set name "):
		name := command[len("set name "):]
		if !codec.IsValidAdvertName(name) {
			return "Error, bad chars", true
		}
		s.setName(name)
		return "OK", true
	case command == "get name":
		s.mu.RLock()
		defer s.mu.RUnlock()
		return "> " + s.name, true

	case command == "board":
		return s.id.Manufacturer, true
	case command == "ver":
		return cli.FormatVersion(s.id.FirmwareVersion, s.id.BuildDate), true

	case command == "get tz.offset":
		s.mu.RLock()
		defer s.mu.RUnlock()
		return "> " + formatTZOffset(s.tzOffset), true
	case strings.HasPrefix(command, "set tz.offset "):
		v, err := strconv.ParseFloat(strings.TrimSpace(command[len("set tz.offset "):]), 32)
		tz := float32(v)
		if err != nil || math.IsNaN(v) || tz < -12 || tz > 14 {
			return "Error, must be from -12 to +14", true
		}
		s.mu.Lock()
		s.tzOffset = tz
		s.saveSettingsLocked()
		s.mu.Unlock()
		return "OK", true

	case command == "get radio":
		s.mu.RLock()
		defer s.mu.RUnlock()
		return fmt.Sprintf("> %s,%s,%d,%d",
			cli.Ftoa(float32(s.radioFreqKHz)/1000), cli.Ftoa3(float32(s.radioBwHz)/1000),
			s.radioSF, s.radioCR), true
	case command == "get freq":
		s.mu.RLock()
		defer s.mu.RUnlock()
		return "> " + cli.Ftoa(float32(s.radioFreqKHz)/1000), true
	case command == "get tx" || strings.HasPrefix(command, "get tx "):
		s.mu.RLock()
		defer s.mu.RUnlock()
		return fmt.Sprintf("> %d", int8(s.txPower)), true // stored as the wire byte
	}
	return s.radioKeyCommand(command)
}

// radioKeyCommand handles the get and set forms of the CommonRadioPrefs keys
// a companion keeps in its settings. Firmware matches each get exactly.
func (s *Server) radioKeyCommand(command string) (string, bool) {
	if key, ok := strings.CutPrefix(command, "get "); ok {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if k, ok := s.radioKeys()[key]; ok && k.Get != nil {
			return "> " + k.Get(), true
		}
		return "", false
	}
	rest, ok := strings.CutPrefix(command, "set ")
	if !ok {
		return "", false
	}
	key, value, ok := strings.Cut(rest, " ")
	if !ok {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.radioKeys()[key]
	if !ok || k.Set == nil {
		return "", false
	}
	if err := k.Set(strings.TrimSpace(value)); err != nil {
		return err.Error(), true
	}
	s.settingsChangedLocked()
	if k.Reply != nil {
		return k.Reply(), true
	}
	return "OK", true
}

// radioKeys returns the radio keys over the server's settings. Callers hold
// s.mu. Errors are the whole reply, as firmware words them.
func (s *Server) radioKeys() map[string]cli.ConfigKey {
	milli := func(v *uint32) (func() float64, func(float64)) {
		return func() float64 { return float64(*v) / 1000 },
			func(f float64) { *v = uint32(math.Round(f * 1000)) }
	}
	af, dutyCycle := cli.AirtimeKeys(milli(&s.airtimeFactor))
	getRx, setRx := milli(&s.rxDelay)
	return map[string]cli.ConfigKey{
		"radio": {Set: func(v string) error {
			freq, bw, sf, cr, ok := cli.ParseRadio(v)
			if !ok {
				return cli.ReplyError("Error, invalid radio params")
			}
			s.radioFreqKHz = uint32(math.Round(freq * 1000))
			s.radioBwHz = uint32(math.Round(bw * 1000))
			s.radioSF, s.radioCR = sf, cr
			return nil
		}},
		"af":        af,
		"dutycycle": dutyCycle,
		"tx": {Set: func(v string) error {
			power, err := strconv.Atoi(v)
			if err != nil || power < -9 || power > int(s.id.MaxTxPower) {
				return cli.ReplyError(fmt.Sprintf("Error, must be -9 to %d", s.id.MaxTxPower))
			}
			s.txPower = uint8(int8(power))
			return nil
		}},
		"rxdelay": {
			Get: func() string { return cli.Ftoa(float32(getRx())) },
			Set: func(v string) error {
				f, err := strconv.ParseFloat(v, 64)
				if err != nil || math.IsNaN(f) || f < 0 || f > 20 {
					return cli.ReplyError("Error, must be 0-20")
				}
				setRx(f)
				return nil
			},
		},
		"path.hash.mode": {
			Get: func() string { return strconv.Itoa(int(s.pathHashMode)) },
			Set: func(v string) error {
				mode, err := strconv.ParseUint(v, 10, 8)
				if err != nil || mode > 2 {
					return cli.ReplyError("Error, must be 0,1, or 2")
				}
				s.pathHashMode = uint8(mode)
				return nil
			},
		},
		"multi.acks": {
			Get: func() string { return strconv.Itoa(int(s.multiAcks)) },
			Set: func(v string) error {
				n, err := strconv.ParseUint(v, 10, 8)
				if err != nil {
					return cli.ReplyError("Error, expected a number")
				}
				s.multiAcks = uint8(n)
				return nil
			},
		},
	}
}

// formatTZOffset formats a timezone offset as firmware's "get tz.offset" does:
// two decimals for an odd number of quarter hours (5.75), otherwise one (5.5,
// -5.0).
func formatTZOffset(tz float32) string {
	q := tz * 4
	if q == float32(int(q)) && int(q)&1 != 0 {
		return strconv.FormatFloat(float64(tz), 'f', 2, 64)
	}
	return strconv.FormatFloat(float64(tz), 'f', 1, 64)
}
