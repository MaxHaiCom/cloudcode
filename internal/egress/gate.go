package egress

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

var ErrClosed = errors.New("exit gate is closed")

type Status struct {
	Epoch      uint64        `json:"epoch"`
	Open       bool          `json:"open"`
	Reason     string        `json:"reason"`
	LeaseUntil time.Time     `json:"lease_until"`
	Active     int           `json:"active"`
	Pending    int           `json:"pending"`
	Evidence   *ExitEvidence `json:"evidence,omitempty"`
}

type Gate struct {
	mu                  sync.Mutex
	dialer              Dialer
	epoch               uint64
	open                bool
	reason              string
	until               time.Time
	timer               *time.Timer
	ctx                 context.Context
	cancel              context.CancelFunc
	active              map[*connection]struct{}
	pending             int
	limit               int
	clock               clockSource
	timeState           clockState
	clockRevision       uint64
	deadline            time.Duration
	leaseID             uint64
	observations        []ExitObservation
	observationCount    uint64
	observationElapsed  time.Duration
	observationRevision uint64
}

func NewGate(d Dialer, limit int) *Gate { return newGate(d, limit, systemClock) }
func newGate(d Dialer, limit int, clock clockSource) *Gate {
	if limit < 1 {
		panic("gate connection limit must be positive")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return &Gate{dialer: d, reason: "not verified", ctx: ctx, cancel: cancel,
		active: make(map[*connection]struct{}), limit: limit, clock: clock}
}

// Every I/O, status and grant observes the sleep-aware clock under the mutex.
// A discontinuity also invalidates probes started before it.
func (g *Gate) observeLocked() (clockReading, error) {
	r, err := g.clock()
	changed := false
	if err == nil {
		changed, err = g.timeState.observe(r)
	}
	if err != nil {
		g.timeState.ready = false
		g.clockRevision++
		g.revokeLocked("clock unavailable")
		return r, err
	}
	if changed {
		g.clockRevision++
		g.revokeLocked("clock changed; recheck required")
	}
	if g.open && r.elapsed >= g.deadline {
		g.revokeLocked("lease expired")
	}
	return r, nil
}

type probeStamp struct {
	revision uint64
	elapsed  time.Duration
}

func (g *Gate) beginProbe() (probeStamp, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.observeLocked()
	return probeStamp{g.clockRevision, r.elapsed}, err
}
func (g *Gate) grantProbe(ttl time.Duration, stamp probeStamp) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.observeLocked()
	if err != nil {
		return err
	}
	if stamp.revision != g.clockRevision || r.elapsed < stamp.elapsed || r.elapsed-stamp.elapsed >= 10*time.Second {
		g.revokeLocked("stale exit check")
		return ErrClosed
	}
	return g.grantLocked(ttl, r)
}

// Grant is for callers that already hold fresh evidence. The asynchronous
// verifier uses grantProbe to reject evidence crossing suspend or clock jumps.
func (g *Gate) Grant(ttl time.Duration) error {
	if ttl <= 0 || ttl > 30*time.Second {
		return errors.New("lease must be in (0,30s]")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.observeLocked()
	if err != nil {
		return err
	}
	return g.grantLocked(ttl, r)
}
func (g *Gate) grantLocked(ttl time.Duration, r clockReading) error {
	if ttl <= 0 || ttl > 30*time.Second {
		return errors.New("lease must be in (0,30s]")
	}
	if !g.open {
		g.epoch++
		g.ctx, g.cancel = context.WithCancel(context.Background())
		g.open = true
	}
	g.reason = "exit verified"
	g.until = r.wall.Add(ttl) // display only, never the lease authority
	g.deadline = r.elapsed + ttl
	g.leaseID++
	if g.timer != nil {
		g.timer.Stop()
	}
	g.scheduleLocked(r.elapsed)
	return nil
}
func (g *Gate) scheduleLocked(now time.Duration) {
	id := g.leaseID
	// Go timers pause in Darwin sleep. Resample promptly after wake for idle
	// sockets; every data path additionally validates synchronously.
	delay := min(100*time.Millisecond, max(time.Nanosecond, g.deadline-now))
	g.timer = time.AfterFunc(delay, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !g.open || g.leaseID != id {
			return
		}
		r, err := g.observeLocked()
		if err == nil && g.open {
			g.scheduleLocked(r.elapsed)
		}
	})
}
func (g *Gate) revokeLocked(reason string) {
	g.open = false
	g.reason = reason
	g.epoch++
	g.cancel()
	if g.timer != nil {
		g.timer.Stop()
	}
	// No new flow can register until all old proxy sockets are closed.
	for c := range g.active {
		c.Conn.Close()
		delete(g.active, c)
	}
}
func (g *Gate) Revoke(reason string) { g.mu.Lock(); defer g.mu.Unlock(); g.revokeLocked(reason) }
func (g *Gate) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.observeLocked()
	return Status{Epoch: g.epoch, Open: g.open, Reason: g.reason, LeaseUntil: g.until, Active: len(g.active), Pending: g.pending, Evidence: g.evidenceLocked(r, err)}
}

type connection struct {
	net.Conn
	gate  *Gate
	epoch uint64
}

func (c *connection) Close() error {
	c.gate.mu.Lock()
	delete(c.gate.active, c)
	c.gate.mu.Unlock()
	return c.Conn.Close()
}
func (c *connection) allowed() bool {
	c.gate.mu.Lock()
	defer c.gate.mu.Unlock()
	_, err := c.gate.observeLocked()
	return err == nil && c.gate.open && c.gate.epoch == c.epoch
}
func (c *connection) Write(b []byte) (int, error) {
	if !c.allowed() {
		c.Close()
		return 0, ErrClosed
	}
	n, err := c.Conn.Write(b)
	if !c.allowed() {
		c.Close()
		// Bytes already handed to the underlying socket cannot be retracted.
		// Preserve n so callers do not mistake this for an unwritten buffer.
		return n, ErrClosed
	}
	return n, err
}
func (c *connection) Read(b []byte) (int, error) {
	if !c.allowed() {
		c.Close()
		return 0, ErrClosed
	}
	n, err := c.Conn.Read(b)
	if !c.allowed() {
		clear(b[:n])
		c.Close()
		return 0, ErrClosed
	}
	return n, err
}
func (g *Gate) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if err := Destination(target); err != nil {
		return nil, err
	}
	g.mu.Lock()
	_, clockErr := g.observeLocked()
	if clockErr != nil || !g.open {
		g.mu.Unlock()
		return nil, ErrClosed
	}
	if len(g.active)+g.pending >= g.limit {
		g.mu.Unlock()
		return nil, errors.New("flow limit reached")
	}
	epoch, leaseCtx := g.epoch, g.ctx
	g.pending++
	g.mu.Unlock()
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(leaseCtx, cancel)
	c, err := g.dialer.DialContext(dialCtx, target)
	stop()
	cancel()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pending--
	if err != nil {
		return nil, err
	}
	_, clockErr = g.observeLocked()
	if ctx.Err() != nil || clockErr != nil || !g.open || g.epoch != epoch {
		c.Close()
		return nil, ErrClosed
	}
	wrapper := &connection{Conn: c, gate: g, epoch: epoch}
	g.active[wrapper] = struct{}{}
	return wrapper, nil
}
