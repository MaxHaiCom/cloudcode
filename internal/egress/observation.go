package egress

import (
	"net/netip"
	"time"
)

const ObservationLimit = 20
const ExitProbeTarget = "https://1.1.1.1/cdn-cgi/trace"

// Only bounded, classified probe metadata crosses the control socket. Never
// serialize response bodies, headers, proxy credentials or raw transport errors.
type ExitObservation struct {
	Sequence   uint64    `json:"sequence"`
	CheckedAt  time.Time `json:"checked_at"`
	DurationMS int64     `json:"duration_ms"`
	ExpectedIP string    `json:"expected_ip"`
	ObservedIP string    `json:"observed_ip,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	Outcome    string    `json:"outcome"`
}

type ExitEvidence struct {
	Version int               `json:"version"`
	Scope   string            `json:"scope"`
	Target  string            `json:"target"`
	Total   uint64            `json:"total"`
	Fresh   bool              `json:"fresh"`
	AgeMS   int64             `json:"age_ms"`
	Samples []ExitObservation `json:"samples"`
}

func validObservation(s ExitObservation) bool {
	ip, err := netip.ParseAddr(s.ExpectedIP)
	if err != nil || !PublicIPv4(ip) || ip.String() != s.ExpectedIP || s.DurationMS < 0 || s.DurationMS > 120000 {
		return false
	}
	if s.ObservedIP != "" {
		ip, err = netip.ParseAddr(s.ObservedIP)
		if err != nil || !PublicIPv4(ip) || ip.String() != s.ObservedIP {
			return false
		}
	}
	if s.HTTPStatus != 0 && (s.HTTPStatus < 100 || s.HTTPStatus > 599) {
		return false
	}
	switch s.Outcome {
	case "matched":
		return s.HTTPStatus == 200 && s.ObservedIP == s.ExpectedIP
	case "ip_mismatch":
		return s.HTTPStatus == 200 && s.ObservedIP != "" && s.ObservedIP != s.ExpectedIP
	case "http_error", "proxy_rejected", "invalid_response", "connection_failed", "timeout", "cancelled", "stale":
		return true
	}
	return false
}

func (g *Gate) recordProbe(s ExitObservation, stamp probeStamp, result error) {
	if !validObservation(s) {
		return // legacy verifier or invalid metadata cannot invent evidence
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	r, err := g.observeLocked()
	if err != nil {
		return
	}
	if result != nil && s.Outcome == "matched" {
		s.Outcome = "stale"
	}
	g.observationCount++
	s.Sequence = g.observationCount
	s.CheckedAt = r.wall.UTC()
	g.observations = append(g.observations, s)
	if len(g.observations) > ObservationLimit {
		g.observations = append([]ExitObservation(nil), g.observations[len(g.observations)-ObservationLimit:]...)
	}
	g.observationElapsed = r.elapsed
	g.observationRevision = stamp.revision
}

// Caller holds g.mu. Freshness uses the same suspend-aware clock as the gate;
// wall-clock labels are for display, never permission or freshness authority.
func (g *Gate) evidenceLocked(r clockReading, clockErr error) *ExitEvidence {
	if len(g.observations) == 0 {
		return nil
	}
	age := int64(-1)
	if clockErr == nil && r.elapsed >= g.observationElapsed && g.observationRevision == g.clockRevision {
		age = int64((r.elapsed - g.observationElapsed) / time.Millisecond)
	}
	return &ExitEvidence{Version: 1, Scope: "host_connect_proxy", Target: ExitProbeTarget,
		Total: g.observationCount, Fresh: age >= 0 && age < 15000, AgeMS: age,
		Samples: append([]ExitObservation(nil), g.observations...)}
}
