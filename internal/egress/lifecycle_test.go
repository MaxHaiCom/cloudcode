package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	r   clockReading
	err error
}

func testClock() *fakeClock {
	return &fakeClock{r: clockReading{elapsedBefore: time.Minute, elapsed: time.Minute, awakeBefore: time.Minute,
		awakeAfter: time.Minute, wall: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)}}
}
func (c *fakeClock) now() (clockReading, error) { c.mu.Lock(); defer c.mu.Unlock(); return c.r, c.err }
func (c *fakeClock) advance(awake, sleep, wallStep time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.r.elapsed += awake + sleep
	c.r.elapsedBefore += awake + sleep
	c.r.awakeBefore += awake
	c.r.awakeAfter += awake
	c.r.wall = c.r.wall.Add(awake + sleep + wallStep)
}
func testGate(t *testing.T, c *fakeClock) (*Gate, net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	g := newGate(dialFunc(func(context.Context, string) (net.Conn, error) { return a, nil }), 1, c.now)
	t.Cleanup(func() { g.Revoke("test finished"); a.Close(); b.Close() })
	if err := g.Grant(15 * time.Second); err != nil {
		t.Fatal(err)
	}
	conn, err := g.DialContext(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	return g, conn, b
}
func requireClosed(t *testing.T, g *Gate, conn, peer net.Conn) {
	t.Helper()
	if _, err := conn.Write([]byte("must not leave")); !errors.Is(err, ErrClosed) {
		t.Fatalf("write allowed: %v", err)
	}
	if _, err := g.DialContext(context.Background(), "1.1.1.1:443"); !errors.Is(err, ErrClosed) {
		t.Fatalf("dial allowed: %v", err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("old socket survived: %v", err)
	}
	if s := g.Status(); s.Open || s.Active != 0 {
		t.Fatalf("not revoked: %+v", s)
	}
}

func TestSuspendShorterThanLeaseStillRequiresRecheck(t *testing.T) {
	c := testClock()
	g, conn, peer := testGate(t, c)
	c.advance(time.Second, time.Second, 0)
	requireClosed(t, g, conn, peer)
}
func TestLongSuspendCannotExtendLease(t *testing.T) {
	c := testClock()
	g, conn, peer := testGate(t, c)
	c.advance(2*time.Second, 3*time.Hour, 0)
	requireClosed(t, g, conn, peer)
}
func TestWallStepsInvalidateWithoutExtendingLease(t *testing.T) {
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(step.String(), func(t *testing.T) {
			c := testClock()
			g, conn, peer := testGate(t, c)
			c.advance(time.Second, 0, step)
			requireClosed(t, g, conn, peer)
		})
	}
}
func TestClockFailureAndRollbackFailClosed(t *testing.T) {
	for _, kind := range []string{"error", "rollback"} {
		t.Run(kind, func(t *testing.T) {
			c := testClock()
			g, conn, peer := testGate(t, c)
			if kind == "error" {
				c.mu.Lock()
				c.err = errors.New("clock error")
				c.mu.Unlock()
			} else {
				c.advance(-time.Second, 0, 0)
			}
			requireClosed(t, g, conn, peer)
		})
	}
}
func TestIdleSocketClosedByClockResample(t *testing.T) {
	c := testClock()
	_, _, peer := testGate(t, c)
	c.advance(0, time.Minute, 0)
	peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle socket not revoked: %v", err)
	}
}
func TestBufferedReadCannotCrossClockChange(t *testing.T) {
	c := testClock()
	a, b := net.Pipe()
	defer b.Close()
	started, release := make(chan struct{}), make(chan struct{})
	wrapped := &controlledRead{Conn: a, started: started, release: release}
	g := newGate(dialFunc(func(context.Context, string) (net.Conn, error) { return wrapped, nil }), 1, c.now)
	defer g.Revoke("end")
	g.Grant(15 * time.Second)
	conn, err := g.DialContext(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		n, e := conn.Read(buf)
		if n != 0 || string(buf) != "\x00\x00\x00\x00" {
			result <- errors.New("stale data returned")
			return
		}
		result <- e
	}()
	<-started
	c.advance(0, time.Second, 0)
	close(release)
	if err := <-result; !errors.Is(err, ErrClosed) {
		t.Fatalf("stale read: %v", err)
	}
}

type controlledRead struct {
	net.Conn
	started, release chan struct{}
}

func (c *controlledRead) Read(b []byte) (int, error) {
	close(c.started)
	<-c.release
	return copy(b, "data"), nil
}

func TestSleepDuringProbeCannotGrant(t *testing.T) {
	c := testClock()
	g := newGate(dialFunc(func(context.Context, string) (net.Conn, error) { return nil, errors.New("not used") }), 1, c.now)
	defer g.Revoke("end")
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	v := NewVerifier(g, func(context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil
	})
	done := make(chan error, 1)
	go func() { done <- v.Check(context.Background()) }()
	<-started
	c.advance(0, time.Second, 0)
	close(release)
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("pre-sleep evidence granted: %v", err)
	}
	if g.Status().Open {
		t.Fatal("gate open from stale evidence")
	}
	if err := v.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !g.Status().Open {
		t.Fatal("fresh evidence could not recover")
	}
}
func TestOverAgeProbeCannotGrant(t *testing.T) {
	c := testClock()
	g := newGate(nil, 1, c.now)
	defer g.Revoke("end")
	v := NewVerifier(g, func(context.Context) error { c.advance(11*time.Second, 0, 0); return nil })
	if err := v.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("old result granted: %v", err)
	}
}
func TestResumeCancelsOldProbeAndChecksFreshRevision(t *testing.T) {
	g := NewGate(nil, 1)
	defer g.Revoke("end")
	started := make(chan struct{})
	var calls atomic.Int32
	v := NewVerifier(g, func(ctx context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
	done := make(chan error, 1)
	go func() { done <- v.Check(context.Background()) }()
	<-started
	v.Pause()
	v.Resume()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := v.Check(ctx); err != nil {
		t.Fatalf("resume lost: %v", err)
	}
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("old result: %v", err)
	}
	if calls.Load() != 2 || !g.Status().Open {
		t.Fatal("resume did not check fresh evidence")
	}
}
func TestWaitingCheckCanCancelWithoutCancellingOwner(t *testing.T) {
	g := NewGate(nil, 1)
	defer g.Revoke("end")
	started, release := make(chan struct{}), make(chan struct{})
	v := NewVerifier(g, func(context.Context) error { close(started); <-release; return nil })
	done := make(chan error, 1)
	go func() { done <- v.Check(context.Background()) }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := v.Check(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait cancellation: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !g.Status().Open {
		t.Fatal("waiting caller cancelled shared probe")
	}
}
func TestCancelledProbeReturningSuccessCannotGrant(t *testing.T) {
	g := NewGate(nil, 1)
	defer g.Revoke("end")
	ctx, cancel := context.WithCancel(context.Background())
	v := NewVerifier(g, func(context.Context) error { cancel(); return nil })
	if err := v.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled result: %v", err)
	}
	if g.Status().Open {
		t.Fatal("cancelled success granted")
	}
}
func TestClockSampleSkewDoesNotMimicSleep(t *testing.T) {
	s := clockState{}
	base := time.Minute
	for i := 0; i < 10; i++ {
		now := base + time.Duration(i)*time.Second
		r := clockReading{elapsedBefore: now + 3*time.Second - time.Millisecond - time.Microsecond,
			elapsed:     now + 3*time.Second + time.Millisecond + time.Microsecond,
			awakeBefore: now - time.Millisecond, awakeAfter: now + time.Millisecond,
			wall: time.Unix(int64(i+1), 0)}
		changed, err := s.observe(r)
		if changed || err != nil {
			t.Fatalf("sample skew triggered suspend: %v %v", changed, err)
		}
	}
}

func TestSleepInsideClockSampleFailsClosed(t *testing.T) {
	for _, sleep := range []time.Duration{time.Millisecond, time.Second} {
		t.Run(sleep.String(), func(t *testing.T) {
			c := testClock()
			g, conn, peer := testGate(t, c)
			c.mu.Lock()
			// Uptime is almost unchanged, but the final continuous sample
			// includes sleep occurring inside the clock read sequence.
			c.r.elapsed += sleep
			c.r.awakeAfter += time.Microsecond
			c.r.wall = c.r.wall.Add(sleep)
			c.mu.Unlock()
			requireClosed(t, g, conn, peer)
		})
	}
}

func TestSystemClockRepeatedSamples(t *testing.T) {
	for i := 0; i < 10000; i++ {
		r, err := systemClock()
		if err != nil || !reliableClockSample(r) {
			t.Fatalf("clock sample %d: %v %+v", i, err, r)
		}
	}
}

type controlledWrite struct {
	net.Conn
	started, release chan struct{}
}

func (c *controlledWrite) Write(b []byte) (int, error) {
	close(c.started)
	<-c.release
	return len(b), nil // models bytes already accepted by the socket
}

func TestBlockedWriteReturnsErrorAfterClockChange(t *testing.T) {
	c := testClock()
	a, b := net.Pipe()
	defer b.Close()
	started, release := make(chan struct{}), make(chan struct{})
	wrapped := &controlledWrite{Conn: a, started: started, release: release}
	g := newGate(dialFunc(func(context.Context, string) (net.Conn, error) { return wrapped, nil }), 1, c.now)
	defer g.Revoke("end")
	if err := g.Grant(15 * time.Second); err != nil {
		t.Fatal(err)
	}
	conn, err := g.DialContext(context.Background(), "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		n, err := conn.Write([]byte("data"))
		if n != 4 {
			result <- errors.New("accepted byte count hidden")
			return
		}
		result <- err
	}()
	<-started
	c.advance(0, time.Second, 0)
	close(release)
	if err := <-result; !errors.Is(err, ErrClosed) {
		t.Fatalf("stale write succeeded: %v", err)
	}
	if s := g.Status(); s.Open || s.Active != 0 {
		t.Fatalf("write did not revoke: %+v", s)
	}
}
