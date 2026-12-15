package cli

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
				return errors.New("expected 0, 1, or 2")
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
				return errors.New("expected off/minimal/moderate/strict")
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
				return errors.New("invalid radio params")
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
		return errors.New("max 64")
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
				return errors.New("must be 0-2")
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
		v = truncate(v, MaxPasswordLen)
		if v == *p.Guest || (*p.ReadOnly != "" && v == *p.ReadOnly) {
			return errors.New("must differ from guest and ro passwords")
		}
		*p.Admin = v
		return nil
	}})
	d.Command("password", func(args []string) string {
		if len(args) == 0 {
			return "Error: usage: password <new>"
		}
		if err := d.Set("password", strings.Join(args, " ")); err != nil {
			return "Error: " + err.Error()
		}
		return "password now: " + *p.Admin
	})
	d.Key("guest.password", ConfigKey{
		Get: func() string { return *p.Guest },
		Set: func(v string) error {
			v = truncate(v, MaxPasswordLen)
			if v != "" && (v == *p.Admin || v == *p.ReadOnly) {
				return errors.New("must differ from admin and ro passwords")
			}
			*p.Guest = v
			return nil
		},
		AllowEmpty: true,
	})
	d.Key("ro.password", ConfigKey{
		Get: func() string { return *p.ReadOnly },
		Set: func(v string) error {
			v = truncate(v, MaxPasswordLen)
			if v != "" && (v == *p.Admin || v == *p.Guest) {
				return errors.New("must differ from admin and guest passwords")
			}
			*p.ReadOnly = v
			return nil
		},
		AllowEmpty: true,
	})
}

// truncate cuts s to at most n bytes, backing up to a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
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
			appData.Name = v
			return nil
		},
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

// FormatClock formats epoch seconds as the "clock" command's reply.
func FormatClock(epoch uint32) string {
	t := time.Unix(int64(epoch), 0).UTC()
	return fmt.Sprintf("%02d:%02d - %02d/%02d/%04d UTC", t.Hour(), t.Minute(), t.Day(), t.Month(), t.Year())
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
