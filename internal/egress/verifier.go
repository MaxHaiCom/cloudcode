package egress

import (
	"context"
	"sync"
	"time"
)

type probe struct {
	revision uint64
	cancel   context.CancelFunc
	done     chan struct{}
	err      error // published by closing done
}

// Pause/Resume cancel old probes. New-revision callers wait for cancellation
// and start a fresh check; same-revision callers share the in-flight result.
type Verifier struct {
	mu       sync.Mutex
	gate     *Gate
	check    func(context.Context) (ExitObservation, error)
	revision uint64
	paused   bool
	flight   *probe
}

func NewVerifier(g *Gate, check func(context.Context) error) *Verifier {
	return NewObservedVerifier(g, func(ctx context.Context) (ExitObservation, error) { return ExitObservation{}, check(ctx) })
}
func NewObservedVerifier(g *Gate, check func(context.Context) (ExitObservation, error)) *Verifier {
	return &Verifier{gate: g, check: check}
}
func (v *Verifier) Pause() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.paused = true
	v.revision++
	if v.flight != nil {
		v.flight.cancel()
	}
	v.gate.Revoke("paused by host")
}
func (v *Verifier) Resume() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.paused = false
	v.revision++
	if v.flight != nil {
		v.flight.cancel()
	}
	v.gate.Revoke("rechecking by host")
}
func (v *Verifier) Check(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		v.mu.Lock()
		if v.paused {
			v.mu.Unlock()
			return ErrClosed
		}
		if old := v.flight; old != nil {
			v.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-old.done:
			}
			v.mu.Lock()
			if v.paused {
				v.mu.Unlock()
				return ErrClosed
			}
			current := old.revision == v.revision
			v.mu.Unlock()
			if current {
				return old.err
			}
			continue
		}
		stamp, err := v.gate.beginProbe()
		if err != nil {
			v.mu.Unlock()
			return err
		}
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		p := &probe{revision: v.revision, cancel: cancel, done: make(chan struct{})}
		v.flight = p
		v.mu.Unlock()
		observation, err := v.check(probeCtx)
		contextErr := probeCtx.Err()
		cancel()
		v.mu.Lock()
		if v.paused || p.revision != v.revision {
			err = ErrClosed
		} else if contextErr != nil {
			err = contextErr
			v.gate.Revoke("exit check cancelled")
		} else if err != nil {
			v.gate.Revoke("exit check failed")
		} else {
			err = v.gate.grantProbe(15*time.Second, stamp)
		}
		if !v.paused && p.revision == v.revision {
			v.gate.recordProbe(observation, stamp, err)
		}
		p.err = err
		v.flight = nil
		close(p.done)
		v.mu.Unlock()
		return err
	}
}
func (v *Verifier) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			v.Pause()
			return
		case <-t.C:
			v.Check(ctx)
		}
	}
}
