//go:build darwin && cgo

package egress

/*
#include <stdint.h>
#include <time.h>
typedef struct { uint64_t elapsed_before, before, after, elapsed; } vm_clock_sample;
static vm_clock_sample vm_clock_now(void) {
    vm_clock_sample s;
    s.elapsed_before = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    s.before = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    s.after = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    s.elapsed = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    return s;
}
*/
import "C"

import "time"

// CLOCK_MONOTONIC_RAW includes sleep on Darwin. Go's time.Now monotonic
// component uses uptime, so it cannot be the lease authority here.
func readClockSample() (clockReading, error) {
	s := C.vm_clock_now()
	return clockReading{elapsedBefore: time.Duration(s.elapsed_before), elapsed: time.Duration(s.elapsed), awakeBefore: time.Duration(s.before),
		awakeAfter: time.Duration(s.after), wall: time.Now().Round(0)}, nil
}
