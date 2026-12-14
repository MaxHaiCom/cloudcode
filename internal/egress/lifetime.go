package egress

import (
	"errors"
	"sync/atomic"
	"time"
)

// Lifetime bounds a private identity with the sleep-aware clock already used by
// Gate. It cannot be renewed; expiry or a clock fault requires a new identity.
type Lifetime struct {
	clock    clockSource
	start    clockReading
	until    time.Time
	deadline time.Duration
	invalid  atomic.Bool
}

func NewLifetime(until time.Time) (*Lifetime, error) { return newLifetime(until, systemClock) }
func newLifetime(until time.Time, clock clockSource) (*Lifetime, error) {
	r, err := clock()
	if err != nil {
		return nil, errors.New("identity clock unavailable")
	}
	remaining := until.Sub(r.wall)
	if remaining <= 0 || remaining > 24*time.Hour || !reliableClockSample(r) {
		return nil, errors.New("invalid identity lifetime")
	}
	return &Lifetime{clock: clock, start: r, until: until.Round(0), deadline: r.elapsed + remaining}, nil
}

func (l *Lifetime) Valid() bool {
	if l == nil || l.invalid.Load() {
		return false
	}
	r, err := l.clock()
	elapsed := r.elapsed - l.start.elapsed
	wall := r.wall.Sub(l.start.wall)
	if err != nil || !reliableClockSample(r) || elapsed < 0 || r.elapsed >= l.deadline || !r.wall.Before(l.until) ||
		wall-elapsed > maxWallStep || elapsed-wall > maxWallStep {
		l.invalid.Store(true)
		return false
	}
	return !l.invalid.Load()
}
