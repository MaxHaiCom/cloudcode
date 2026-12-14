package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// PinnedHTTP never invokes the host resolver or follows redirects. The caller
// supplies a fixed destination and a URL whose TLS identity is still verified.
func PinnedHTTP(d Dialer, address string) *http.Client {
	return &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16384,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.DialContext(ctx, address)
			},
		},
	}
}

// VerifyExit makes an anonymous request through the very same CONNECT proxy.
// This verifies a sample's public IP, not a provider's residential classification
// nor the route of every future destination; those require further evidence.
func VerifyExit(ctx context.Context, proxy *Proxy, expected netip.Addr) error {
	_, err := ProbeExit(ctx, proxy, expected)
	return err
}
func ProbeExit(ctx context.Context, proxy *Proxy, expected netip.Addr) (ExitObservation, error) {
	return ProbeExitWithClient(ctx, PinnedHTTP(proxy, "1.1.1.1:443"), expected)
}

// VerifyExitWithClient uses the same bounded response validation with a caller-
// owned transport. The CLI always uses VerifyExit; the controlled VM test uses
// a private certificate pool and a local fixture, never the host trust store.
func VerifyExitWithClient(ctx context.Context, client *http.Client, expected netip.Addr) error {
	_, err := ProbeExitWithClient(ctx, client, expected)
	return err
}
func ProbeExitWithClient(ctx context.Context, client *http.Client, expected netip.Addr) (sample ExitObservation, failure error) {
	start := time.Now()
	sample.ExpectedIP = expected.String()
	sample.Outcome = "invalid_response"
	defer func() { sample.DurationMS = time.Since(start).Milliseconds() }()
	if client == nil {
		return sample, fmt.Errorf("exit probe client is required")
	}
	defer client.CloseIdleConnections()
	if !PublicIPv4(expected) {
		return sample, fmt.Errorf("expected exit must be public IPv4")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", ExitProbeTarget, nil)
	if err != nil {
		return sample, err
	}
	resp, err := client.Do(req)
	if err != nil {
		sample.Outcome = "connection_failed"
		var rejected *ProxyStatusError
		if errors.As(err, &rejected) {
			sample.Outcome = "proxy_rejected"
			sample.HTTPStatus = rejected.Code
		} else if errors.Is(err, context.DeadlineExceeded) {
			sample.Outcome = "timeout"
		} else if errors.Is(err, context.Canceled) {
			sample.Outcome = "cancelled"
		}
		return sample, err
	}
	defer resp.Body.Close()
	sample.HTTPStatus = resp.StatusCode
	if resp.StatusCode != 200 {
		sample.Outcome = "http_error"
		return sample, fmt.Errorf("exit probe HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			sample.Outcome = "timeout"
		} else if errors.Is(err, context.Canceled) {
			sample.Outcome = "cancelled"
		}
		return sample, err
	}
	if len(b) > 8192 {
		return sample, fmt.Errorf("exit probe too large")
	}
	var ips []netip.Addr
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "ip=") {
			ip, err := netip.ParseAddr(strings.TrimPrefix(line, "ip="))
			if err != nil || !PublicIPv4(ip) {
				return sample, fmt.Errorf("invalid exit address")
			}
			ips = append(ips, ip)
		}
	}
	if len(ips) != 1 {
		return sample, fmt.Errorf("invalid exit address count")
	}
	sample.ObservedIP = ips[0].String()
	if ips[0] != expected {
		sample.Outcome = "ip_mismatch"
		return sample, fmt.Errorf("exit IP mismatch")
	}
	sample.Outcome = "matched"
	return sample, nil
}
