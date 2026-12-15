package cli

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/router"
)

// RouterKeys registers the keys firmware's CommonCLI and CommonRadioPrefs keep
// in mesh settings: path.hash.mode, loop.detect, flood.max, flood.max.advert,
// flood.max.unscoped, radio, freq (read-only), af, dutycycle, txdelay and
// direct.txdelay.
func RouterKeys(d *Dispatcher, r *router.Router) {
	d.Key("path.hash.mode", ConfigKey{
		Get: func() string { return strconv.Itoa(int(r.GetPathHashMode())) },
		Set: func(v string) error {
			mode, err := strconv.ParseUint(v, 10, 8)
			if err != nil || mode > 2 {
				return ReplyError("Error, must be 0,1, or 2")
			}
			r.SetPathHashMode(uint8(mode))
			return nil
		},
	})
	d.Key("loop.detect", ConfigKey{
		Get: func() string { return router.LoopDetectName(r.GetLoopDetect()) },
		Set: func(v string) error {
			level, ok := router.ParseLoopDetectLevel(v)
			if !ok {
				return ReplyError("Error, must be: off, minimal, moderate, or strict")
			}
			r.SetLoopDetect(level)
			return nil
		},
	})
	hopsKey := func(get func() int, set func(int)) ConfigKey {
		return ConfigKey{
			Get: func() string { return strconv.Itoa(get()) },
			Set: func(v string) error { return setHops(v, set) },
		}
	}
	d.Key("flood.max", hopsKey(r.GetMaxFloodHops, r.SetMaxFloodHops))
	d.Key("flood.max.advert", hopsKey(r.GetMaxAdvertFloodHops, r.SetMaxAdvertFloodHops))
	d.Key("flood.max.unscoped", hopsKey(r.GetMaxUnscopedFloodHops, r.SetMaxUnscopedFloodHops))

	d.Key("radio", ConfigKey{
		Get: func() string {
			p := r.Radio()
			return fmt.Sprintf("%s,%s,%d,%d", Ftoa(float32(p.FrequencyMHz)), Ftoa3(float32(p.BandwidthKHz)), p.SpreadingFactor, p.CodingRate)
		},
		Set: func(v string) error {
			freq, bw, sf, cr, ok := ParseRadio(v)
			if !ok {
				return ReplyError("Error, invalid radio params")
			}
			r.SetRadio(router.RadioParams{FrequencyMHz: freq, BandwidthKHz: bw, SpreadingFactor: sf, CodingRate: cr})
			return nil
		},
	})
	d.Key("freq", ConfigKey{Get: func() string { return Ftoa(float32(r.Radio().FrequencyMHz)) }})

	af, dutyCycle := AirtimeKeys(r.GetAirtimeFactor, r.SetAirtimeFactor)
	d.Key("af", af)
	d.Key("dutycycle", dutyCycle)
	d.Key("txdelay", delayFactorKey(r.GetTxDelayFactor, r.SetTxDelayFactor))
	d.Key("direct.txdelay", delayFactorKey(r.GetDirectTxDelayFactor, r.SetDirectTxDelayFactor))
}

// setHops parses a hop count of 0 to 64 and applies it via set. As in firmware,
// 0 stops the matching floods from being forwarded at all.
func setHops(v string, set func(int)) error {
	hops, err := strconv.Atoi(v)
	if err != nil || hops < 0 {
		return errors.New("expected a non-negative number")
	}
	if hops > codec.MaxPathSize {
		return ReplyError("Error, max 64")
	}
	set(hops)
	return nil
}

func delayFactorKey(get func() float64, set func(float64)) ConfigKey {
	return ConfigKey{
		Get: func() string { return Ftoa(float32(get())) },
		Set: func(v string) error {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(f) || f < 0 || f > 2 {
				return ReplyError("Error, must be 0-2")
			}
			set(f)
			return nil
		},
	}
}

// AdvertIntervalKeys returns firmware's advert.interval and flood.advert.interval
// keys. The local interval is shown and set in minutes (0, or 60 to 240) but
// stored in 2-minute units; the flood interval is in hours (0, or 3 to 168).
func AdvertIntervalKeys(getLocal func() uint8, setLocal func(uint8), getFlood func() uint8, setFlood func(uint8)) (local, flood ConfigKey) {
	local = ConfigKey{
		Get: func() string { return strconv.Itoa(int(getLocal()) * 2) },
		Set: func(v string) error {
			mins, err := strconv.Atoi(v)
			if err != nil || (mins != 0 && (mins < 60 || mins > 240)) {
				return errors.New("interval range is 60-240 minutes")
			}
			setLocal(uint8(mins / 2))
			return nil
		},
	}
	flood = ConfigKey{
		Get: func() string { return strconv.Itoa(int(getFlood())) },
		Set: func(v string) error {
			hours, err := strconv.Atoi(v)
			if err != nil || (hours != 0 && (hours < 3 || hours > 168)) {
				return errors.New("interval range is 3-168 hours")
			}
			setFlood(uint8(hours))
			return nil
		},
	}
	return local, flood
}

// MultiAcksKey returns firmware's multi.acks key: how many extra ACK copies to
// send ahead of each ACK.
func MultiAcksKey(get func() int, set func(int)) ConfigKey {
	return ConfigKey{
		Get: func() string { return strconv.Itoa(get()) },
		Set: func(v string) error {
			acks, err := strconv.Atoi(v)
			if err != nil || acks < 0 {
				return errors.New("expected a non-negative number")
			}
			set(acks)
			return nil
		},
	}
}

// MaxPasswordLen is the longest password firmware keeps (a 16-byte buffer).
const MaxPasswordLen = 15

// Passwords points at a role's login passwords for PasswordKeys.
type Passwords struct {
	Admin, Guest, ReadOnly *string
}

// PasswordKeys registers firmware's "password" command and its guest.password
// and ro.password keys. Firmware v1.19 requires the three to differ, since a
// login is matched against them in order and a clash would hide the later role.
//
// "password" is also a write-only key, so a change fires AfterSet and a saved
// value can be restored with Load like any other setting.
func PasswordKeys(d *Dispatcher, p Passwords) {
	d.Key("password", ConfigKey{Set: func(v string) error {
		v = codec.TruncateUTF8(v, MaxPasswordLen)
		if v == *p.Guest || (*p.ReadOnly != "" && v == *p.ReadOnly) {
			return ReplyError("Error, must differ from guest and ro passwords")
		}
		*p.Admin = v
		return nil
	}, Verbatim: true})
	d.Handle("password", func(c Call) string {
		if c.Rest == "" {
			return "Unknown command"
		}
		if err := d.Set("password", c.Rest); err != nil {
			return err.Error()
		}
		return "password now: " + *p.Admin
	})
	d.Key("guest.password", ConfigKey{
		Get: func() string { return *p.Guest },
		Set: func(v string) error {
			v = codec.TruncateUTF8(v, MaxPasswordLen)
			if v != "" && (v == *p.Admin || v == *p.ReadOnly) {
				return ReplyError("Error, must differ from admin and ro passwords")
			}
			*p.Guest = v
			return nil
		},
		AllowEmpty: true,
		Verbatim:   true,
	})
	d.Key("ro.password", ConfigKey{
		Get: func() string { return *p.ReadOnly },
		Set: func(v string) error {
			v = codec.TruncateUTF8(v, MaxPasswordLen)
			if v != "" && (v == *p.Admin || v == *p.Guest) {
				return ReplyError("Error, must differ from admin and guest passwords")
			}
			*p.ReadOnly = v
			return nil
		},
		AllowEmpty: true,
		Verbatim:   true,
	})
}

// IdentityKeys registers the name, lat and lon keys over the app data a node
// advertises, so a change shows up in its next advert.
func IdentityKeys(d *Dispatcher, appData *codec.AdvertAppData) {
	d.Key("name", ConfigKey{
		Get: func() string { return appData.Name },
		Set: func(v string) error {
			if !codec.IsValidAdvertName(v) {
				return ErrBadNameChars
			}
			appData.Name = codec.TruncateUTF8(v, MaxNameLen)
			return nil
		},
		Verbatim: true,
	})
	coordKey := func(dst **float64, errMsg string) ConfigKey {
		return ConfigKey{
			Get: func() string {
				if *dst == nil {
					return "0.000000"
				}
				return fmt.Sprintf("%f", **dst)
			},
			Set: func(v string) error {
				// Phone keyboards sometimes send U+2212 for a minus sign.
				f, err := strconv.ParseFloat(strings.ReplaceAll(v, "−", "-"), 64)
				if err != nil {
					return errors.New(errMsg)
				}
				*dst = &f
				return nil
			},
		}
	}
	d.Key("lat", coordKey(&appData.Lat, "bad latitude"))
	d.Key("lon", coordKey(&appData.Lon, "bad longitude"))
}

// MaxNameLen is the longest node name firmware keeps (a 32-byte buffer).
const MaxNameLen = 31

// MaxOwnerInfoLen is the longest owner.info firmware keeps (a 120-byte buffer).
const MaxOwnerInfoLen = 119

// OwnerInfoKey returns firmware's owner.info key over info. Firmware stores
// each '|' as a newline, so the owner info can span lines, and shows newlines
// as '|' again.
func OwnerInfoKey(info *string) ConfigKey {
	return ConfigKey{
		Get: func() string { return strings.ReplaceAll(*info, "\n", "|") },
		Set: func(v string) error {
			*info = codec.TruncateUTF8(strings.ReplaceAll(v, "|", "\n"), MaxOwnerInfoLen)
			return nil
		},
		Verbatim: true,
	}
}

// FormatClock formats epoch seconds as the "clock" command's reply.
func FormatClock(epoch uint32) string {
	t := time.Unix(int64(epoch), 0).UTC()
	return fmt.Sprintf("%02d:%02d - %d/%d/%d UTC", t.Hour(), t.Minute(), t.Day(), int(t.Month()), t.Year())
}

// ClockSync implements "clock sync": set the clock to one second past the
// remote command's timestamp, if that is ahead of now. From the local console
// the timestamp is 0, so it never is. A nil set reports "unsupported".
func ClockSync(now, senderTimestamp uint32, set func(epoch uint32) error) string {
	if set == nil {
		return "unsupported"
	}
	if senderTimestamp <= now {
		return "ERR: clock cannot go backwards"
	}
	return setClockReply(senderTimestamp+1, set)
}

// SetTime implements "time <epoch>", which firmware only lets move the clock
// forward. A nil set reports "unsupported".
func SetTime(now uint32, set func(epoch uint32) error, arg string) string {
	if set == nil {
		return "unsupported"
	}
	epoch, err := strconv.ParseUint(strings.TrimSpace(arg), 10, 32)
	if err != nil {
		return "Error: bad epoch"
	}
	if uint32(epoch) <= now {
		return "(ERR: clock cannot go backwards)"
	}
	return setClockReply(uint32(epoch), set)
}

func setClockReply(epoch uint32, set func(uint32) error) string {
	if err := set(epoch); err != nil {
		return "Error: " + err.Error()
	}
	return "OK - clock set: " + FormatClock(epoch)
}

// RegionLoadCommand starts "region load" on r's region map: d captures the
// lines that follow, one region each, until a blank line replaces the map.
// Like firmware, it replies with nothing until then.
func RegionLoadCommand(d *Dispatcher, r *router.Router) string {
	if r == nil || r.RegionMap() == nil {
		return "Err - regions not enabled"
	}
	load := r.RegionMap().StartLoad()
	d.Capture(func(line string) (string, bool) {
		reply, done := load.Line(line)
		if done {
			r.RefreshDefaultScope()
		}
		return reply, done
	})
	return ""
}

// RegionCommand runs a "region ..." subcommand against r's region map, saving
// through save (when non-nil) on "region save".
func RegionCommand(r *router.Router, save func([]byte) error, args []string) string {
	if r == nil || r.RegionMap() == nil {
		return "Err - regions not enabled"
	}
	rm := r.RegionMap()
	var saveFn func() error
	if save != nil {
		saveFn = func() error { return save(rm.MarshalBinary()) }
	}
	reply := rm.HandleCLICommand(args, saveFn)
	r.RefreshDefaultScope()
	return reply
}
