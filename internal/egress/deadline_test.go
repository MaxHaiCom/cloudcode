package egress

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPersistentDeadlineDoesNotRenewAfterRestartOrSleep(t *testing.T) {
	wall := time.Unix(1800000000, 0)
	d := PersistentDeadline{int64(time.Minute), wall.UnixNano(), int64(10 * time.Second)}
	b, _ := json.Marshal(d)
	var restarted PersistentDeadline
	if err := json.Unmarshal(b, &restarted); err != nil {
		t.Fatal(err)
	}
	sample := func(elapsed, awake time.Duration, offset time.Duration) clockReading {
		return clockReading{elapsedBefore: time.Minute + elapsed, elapsed: time.Minute + elapsed,
			awakeBefore: awake, awakeAfter: awake, wall: wall.Add(offset)}
	}
	if !restarted.validAt(sample(9*time.Second, time.Second, 9*time.Second)) {
		t.Fatal("valid original window rejected")
	}
	for _, s := range []clockReading{
		sample(10*time.Second, time.Second, 10*time.Second), // sleeping still expires
		sample(9*time.Second, time.Second, 0),               // wall rolled backward
		sample(time.Second, time.Second, 9*time.Second),     // wall jumped forward
		sample(-time.Second, 0, time.Second),                // boot/clock origin changed
	} {
		if restarted.validAt(s) {
			t.Fatal("expired or discontinuous persisted window accepted")
		}
	}
}
