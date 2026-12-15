package cli

import (
	"strings"

	"github.com/kabili207/meshcore-go/device/advert"
)

// HardwareKeys registers the keys firmware answers from board features a Go
// node doesn't have, with the replies of a board that lacks them.
func HardwareKeys(d *Dispatcher) {
	d.Key("bridge.type", ConfigKey{Get: func() string { return "none" }})
	d.Key("pwrmgt.support", ConfigKey{Get: func() string { return "unsupported" }})
	d.Key("adc.multiplier", ConfigKey{
		Get: func() string { return "Error: unsupported" },
		Set: func(string) error { return ReplyError("Error: unsupported") },
		Raw: true,
	})
}

var locationPolicies = [...]string{
	advert.LocationNone:  "none",
	advert.LocationShare: "share",
	advert.LocationPrefs: "prefs",
}

// AdvertLocKey returns firmware's advert.loc key, which picks the location
// adverts carry. Like firmware, set matches the start of the value.
func AdvertLocKey(get func() advert.LocationPolicy, set func(advert.LocationPolicy)) ConfigKey {
	return ConfigKey{
		Get: func() string { return locationPolicies[get()] },
		Set: func(v string) error {
			for p, name := range locationPolicies {
				if strings.HasPrefix(v, name) {
					set(advert.LocationPolicy(p))
					return nil
				}
			}
			return ReplyError("Error, invalid policy")
		},
		Verbatim: true,
	}
}
