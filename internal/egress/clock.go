package egress

import (
	"errors"
	"time"
)

// The continuous clock brackets both uptime reads. The final continuous value
// is the authority, so suspend during sampling cannot leave a pre-sleep lease.
type clockReading struct {
	elapsedBefore, awakeBefore, awakeAfter, elapsed time.Duration
	wall                                            time.Time
}

type clockSource func() (clockReading, error)

type clockState struct {
	ready              bool
	last               clockReading
	sleepMin, sleepMax time.Duration
}

const clockResolution = 10 * time.Microsecond
const maxClockSample = 100 * time.Millisecond
const maxWallStep = 2 * time.Second

func reliableClockSample(r clockReading) bool {
	continuousSpan := r.elapsed - r.elapsedBefore
	awakeSpan := r.awakeAfter - r.awakeBefore
	return r.elapsedBefore > 0 && r.awakeBefore > 0 && awakeSpan >= 0 &&
		continuousSpan >= 0 && continuousSpan <= maxClockSample &&
		continuousSpan-awakeSpan >= -clockResolution &&
		continuousSpan-awakeSpan <= clockResolution && !r.wall.IsZero()
}

func systemClock() (clockReading, error) {
	// A scheduling interruption at an outer sampling edge is indistinguishable
	// from suspend. Retry a small bounded number of times, then fail closed.
	for attempt := 0; attempt < 3; attempt++ {
		r, err := readClockSample()
		if err != nil {
			return r, err
		}
		if reliableClockSample(r) {
			return r, nil
		}
	}
	return clockReading{}, errors.New("unreliable suspend-aware clock sample")
}

func (s *clockState) observe(r clockReading) (bool, error) {
	if !reliableClockSample(r) {
		s.ready = false
		return false, errors.New("unreliable suspend-aware clock sample")
	}
	low := r.elapsedBefore - r.awakeBefore - clockResolution
	high := r.elapsed - r.awakeAfter + clockResolution
	changed := false
	if s.ready {
		wallDelta := r.wall.Sub(s.last.wall)
		elapsedDelta := r.elapsed - s.last.elapsed
		changed = elapsedDelta < 0 || r.awakeAfter < s.last.awakeBefore ||
			low > s.sleepMax || high < s.sleepMin ||
			wallDelta-elapsedDelta > maxWallStep || elapsedDelta-wallDelta > maxWallStep
		if !changed {
			// Tighten rather than letting repeated skew move the baseline.
			low = max(low, s.sleepMin)
			high = min(high, s.sleepMax)
		}
	}
	s.ready, s.last, s.sleepMin, s.sleepMax = true, r, low, high
	return changed, nil
}
