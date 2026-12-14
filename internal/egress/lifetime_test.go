package egress

import (
	"errors"
	"testing"
	"time"
)

func TestIdentityLifetimeIncludesSleepAndCannotRevive(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	r := clockReading{elapsedBefore: time.Hour, elapsed: time.Hour, awakeBefore: time.Hour, awakeAfter: time.Hour, wall: start}
	l, err := newLifetime(start.Add(time.Hour), func() (clockReading, error) { return r, nil })
	if err != nil || !l.Valid() {
		t.Fatal("initial lifetime unavailable", err)
	}
	// Sleep advances continuous and wall time while uptime remains frozen.
	r.elapsedBefore += 30 * time.Minute
	r.elapsed += 30 * time.Minute
	r.wall = r.wall.Add(30 * time.Minute)
	if !l.Valid() {
		t.Fatal("unexpired identity was lost during ordinary sleep")
	}
	r.elapsedBefore += 30 * time.Minute
	r.elapsed += 30 * time.Minute
	r.wall = r.wall.Add(30 * time.Minute)
	if l.Valid() {
		t.Fatal("identity lifetime was extended by sleep")
	}
	r.elapsedBefore = time.Hour
	r.elapsed = time.Hour
	r.wall = start
	if l.Valid() {
		t.Fatal("expired identity revived after clock reset")
	}
}

func TestIdentityLifetimeRejectsClockFaults(t *testing.T) {
	for _, fault := range []string{"backward", "forward", "unavailable"} {
		t.Run(fault, func(t *testing.T) {
			r := clockReading{elapsedBefore: time.Hour, elapsed: time.Hour, awakeBefore: time.Hour, awakeAfter: time.Hour, wall: time.Unix(1_800_000_000, 0)}
			var failure error
			l, err := newLifetime(r.wall.Add(time.Hour), func() (clockReading, error) { return r, failure })
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "backward":
				r.wall = r.wall.Add(-time.Minute)
			case "forward":
				r.wall = r.wall.Add(time.Minute)
			case "unavailable":
				failure = errors.New("synthetic clock fault")
			}
			if l.Valid() {
				t.Fatal("clock fault retained identity")
			}
		})
	}
}
