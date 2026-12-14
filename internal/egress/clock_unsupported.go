//go:build (!darwin && !linux) || (darwin && !cgo)

package egress

import "errors"

// Never silently fall back to an uptime-only clock on unsupported builds.
func readClockSample() (clockReading, error) {
	return clockReading{}, errors.New("suspend-aware clock unavailable (Darwin requires cgo)")
}
