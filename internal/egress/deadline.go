package egress

import (
	"errors"
	"time"
)

// PersistentDeadline retains the original sleep-aware deadline across a
// supervisor restart. Recreating a fresh timer from only wall time could extend
// a transaction after a clock correction. It grants no authority by itself.
type PersistentDeadline struct {
	StartedContinuous int64 `json:"started_continuous"`
	StartedUnixNano   int64 `json:"started_unix_nano"`
	DurationNano      int64 `json:"duration_nano"`
}

func NewPersistentDeadline(duration time.Duration) (PersistentDeadline, error) {
	r, err := systemClock()
	if err != nil || !reliableClockSample(r) || duration <= 0 || duration > 24*time.Hour {
		return PersistentDeadline{}, errors.New("transaction clock unavailable")
	}
	return PersistentDeadline{int64(r.elapsed), r.wall.UnixNano(), int64(duration)}, nil
}

func (d PersistentDeadline) Valid() bool {
	r, err := systemClock()
	return err == nil && d.validAt(r)
}

func (d PersistentDeadline) validAt(r clockReading) bool {
	if d.StartedContinuous < 0 || d.StartedUnixNano <= 0 || d.DurationNano <= 0 || d.DurationNano > int64(24*time.Hour) || !reliableClockSample(r) {
		return false
	}
	elapsed := r.elapsed - time.Duration(d.StartedContinuous)
	wall := r.wall.Sub(time.Unix(0, d.StartedUnixNano))
	return elapsed >= 0 && elapsed < time.Duration(d.DurationNano) && wall < time.Duration(d.DurationNano) &&
		wall-elapsed <= maxWallStep && elapsed-wall <= maxWallStep
}
