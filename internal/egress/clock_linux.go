//go:build linux

package egress

import (
	"time"

	"golang.org/x/sys/unix"
)

func readClockSample() (clockReading, error) {
	var elapsedBefore, before, after, elapsed unix.Timespec
	for _, item := range []struct {
		id int32
		ts *unix.Timespec
	}{{unix.CLOCK_BOOTTIME, &elapsedBefore}, {unix.CLOCK_MONOTONIC, &before}, {unix.CLOCK_MONOTONIC, &after}, {unix.CLOCK_BOOTTIME, &elapsed}} {
		if err := unix.ClockGettime(item.id, item.ts); err != nil {
			return clockReading{}, err
		}
	}
	return clockReading{elapsedBefore: time.Duration(elapsedBefore.Nano()), elapsed: time.Duration(elapsed.Nano()), awakeBefore: time.Duration(before.Nano()),
		awakeAfter: time.Duration(after.Nano()), wall: time.Now().Round(0)}, nil
}
