package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type observationTransport func(*http.Request) (*http.Response, error)

func (f observationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProbeObservationClassificationAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		name, body, outcome, observed string
		status                        int
		err                           error
	}{
		{"match", "ip=8.8.4.4\nsecret=SYNTHETIC_PRIVATE", "matched", "8.8.4.4", 200, nil},
		{"mismatch", "ip=9.9.9.9\n", "ip_mismatch", "9.9.9.9", 200, nil},
		{"duplicate", "ip=8.8.4.4\nip=8.8.4.4\n", "invalid_response", "", 200, nil},
		{"private", "ip=127.0.0.1\n", "invalid_response", "", 200, nil},
		{"missing", "secret=SYNTHETIC_PRIVATE", "invalid_response", "", 200, nil},
		{"oversize", "ip=8.8.4.4\n" + strings.Repeat("x", 8192), "invalid_response", "", 200, nil},
		{"http", "SYNTHETIC_PRIVATE", "http_error", "", 503, nil},
		{"auth", "", "proxy_rejected", "", 407, &ProxyStatusError{Code: 407}},
		{"upstream", "", "proxy_rejected", "", 502, &ProxyStatusError{Code: 502}},
		{"timeout", "", "timeout", "", 0, context.DeadlineExceeded},
		{"cancelled", "", "cancelled", "", 0, context.Canceled},
		{"transport", "", "connection_failed", "", 0, errors.New("SYNTHETIC_PRIVATE")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: observationTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != ExitProbeTarget || r.Method != "GET" {
					t.Fatal("probe destination changed")
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: http.Header{}}, nil
			})}
			sample, err := ProbeExitWithClient(context.Background(), client, netip.MustParseAddr("8.8.4.4"))
			if sample.Outcome != tc.outcome || sample.ObservedIP != tc.observed || sample.HTTPStatus != tc.status || (err == nil) != (tc.outcome == "matched") || !validObservation(sample) {
				t.Fatalf("classification: %+v, %v", sample, err)
			}
			data, e := json.Marshal(sample)
			if e != nil || strings.Contains(string(data), "SYNTHETIC_PRIVATE") {
				t.Fatal("raw response or transport error escaped")
			}
		})
	}
}

func matchedObservation() ExitObservation {
	return ExitObservation{ExpectedIP: "8.8.4.4", ObservedIP: "8.8.4.4", HTTPStatus: 200, Outcome: "matched", DurationMS: 7}
}

func TestObservationHistoryBoundCopyAndControlSize(t *testing.T) {
	c := testClock()
	g := newGate(nil, 1, c.now)
	defer g.Revoke("end")
	v := NewObservedVerifier(g, func(context.Context) (ExitObservation, error) { return matchedObservation(), nil })
	for i := 0; i < 27; i++ {
		if err := v.Check(context.Background()); err != nil {
			t.Fatal(err)
		}
		c.advance(time.Millisecond, 0, 0)
	}
	s := g.Status()
	e := s.Evidence
	if !s.Open || e == nil || len(e.Samples) != 20 || e.Total != 27 || e.Samples[0].Sequence != 8 || !e.Fresh || e.AgeMS != 1 {
		t.Fatalf("history: %+v", e)
	}
	data, err := json.Marshal(s)
	if err != nil || len(data) > 10000 {
		t.Fatalf("control response exceeds reserved budget: %d %v", len(data), err)
	}
	e.Samples[0].ObservedIP = "9.9.9.9"
	if g.Status().Evidence.Samples[0].ObservedIP != "8.8.4.4" {
		t.Fatal("snapshot mutates live history")
	}
	c.advance(15*time.Second, 0, 0)
	s = g.Status()
	if s.Open || s.Evidence.Fresh {
		t.Fatal("expired history presented as current")
	}
}

func TestObservationClockChangesInvalidateHistory(t *testing.T) {
	for _, kind := range []string{"sleep", "wall", "error"} {
		t.Run(kind, func(t *testing.T) {
			c := testClock()
			g := newGate(nil, 1, c.now)
			defer g.Revoke("end")
			v := NewObservedVerifier(g, func(context.Context) (ExitObservation, error) { return matchedObservation(), nil })
			if err := v.Check(context.Background()); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "sleep":
				c.advance(0, time.Second, 0)
			case "wall":
				c.advance(0, 0, -time.Hour)
			case "error":
				c.mu.Lock()
				c.err = errors.New("clock failed")
				c.mu.Unlock()
			}
			s := g.Status()
			if s.Open || s.Evidence == nil || s.Evidence.Fresh || s.Evidence.AgeMS != -1 {
				t.Fatalf("old observation survived %s: %+v", kind, s)
			}
		})
	}
}

func TestObservedVerifierDoesNotPublishCancelledRevision(t *testing.T) {
	g := NewGate(nil, 1)
	defer g.Revoke("end")
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	v := NewObservedVerifier(g, func(context.Context) (ExitObservation, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return matchedObservation(), nil
	})
	done := make(chan error, 1)
	go func() { done <- v.Check(context.Background()) }()
	<-started
	v.Pause()
	v.Resume()
	close(release)
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("old revision: %v", err)
	}
	if g.Status().Evidence != nil {
		t.Fatal("cancelled old revision published")
	}
	if err := v.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g.Status().Evidence.Total != 1 {
		t.Fatal("old revision counted")
	}
	v.Pause()
	if s := g.Status(); s.Open || s.Evidence.Total != 1 {
		t.Fatal("pause lost history or reopened")
	}
}

func TestProbeCrossingSleepRecordedAsStale(t *testing.T) {
	c := testClock()
	g := newGate(nil, 1, c.now)
	defer g.Revoke("end")
	v := NewObservedVerifier(g, func(context.Context) (ExitObservation, error) {
		c.advance(0, time.Second, 0)
		return matchedObservation(), nil
	})
	if err := v.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("sleep: %v", err)
	}
	s := g.Status()
	if s.Open || s.Evidence == nil || s.Evidence.Fresh || s.Evidence.Samples[0].Outcome != "stale" {
		t.Fatalf("stale sample: %+v", s)
	}
}
