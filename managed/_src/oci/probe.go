// Package main checks an explicit loopback gateway. Neither DNS nor HTTP may
// consult host routing for an external destination.
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	errDNS   = errors.New("controlled DNS failed")
	errProbe = errors.New("HTTPS exit probe failed")
	errIP    = errors.New("unexpected exit IPv4")
)

func bounded(resp *http.Response, size int64) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > size {
		return nil, errProbe
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, size+1))
	if err != nil || int64(len(data)) > size {
		return nil, errProbe
	}
	return data, nil
}

// Match the complete question and walk only its CNAME chain. Ignore unrelated
// addresses when selecting the result and refuse non-public destinations.
func answer(q dnsmessage.Question, wire []byte) (netip.Addr, error) {
	var m dnsmessage.Message
	if len(wire) > 4096 || m.Unpack(wire) != nil || !m.Response || m.ID != 0 || m.OpCode != 0 ||
		m.Truncated || m.RCode != dnsmessage.RCodeSuccess || len(m.Questions) != 1 || m.Questions[0] != q {
		return netip.Addr{}, errDNS
	}
	aliases := map[string]string{}
	ips := map[string]netip.Addr{}
	for _, r := range m.Answers {
		name := strings.ToLower(r.Header.Name.String())
		if r.Header.Class != dnsmessage.ClassINET {
			return netip.Addr{}, errDNS
		}
		switch rr := r.Body.(type) {
		case *dnsmessage.CNAMEResource:
			if _, exists := aliases[name]; exists {
				return netip.Addr{}, errDNS
			}
			aliases[name] = strings.ToLower(rr.CNAME.String())
		case *dnsmessage.AResource:
			ip := netip.AddrFrom4(rr.A)
			if !egress.PublicIPv4(ip) {
				return netip.Addr{}, errDNS
			}
			if !ips[name].IsValid() {
				ips[name] = ip
			}
		default:
			return netip.Addr{}, errDNS
		}
	}
	name := strings.ToLower(q.Name.String())
	for range 12 {
		next, cname := aliases[name]
		if ip := ips[name]; ip.IsValid() && !cname {
			return ip, nil
		}
		if !cname || ips[name].IsValid() {
			break
		}
		name = next
	}
	return netip.Addr{}, errDNS
}

func resolve(ctx context.Context, via egress.Dialer, host string) (netip.Addr, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return netip.Addr{}, errDNS
	}
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	wire, err := m.Pack()
	if err != nil {
		return netip.Addr{}, errDNS
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://cloudflare-dns.com/dns-query", bytes.NewReader(wire))
	if err != nil {
		return netip.Addr{}, errDNS
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := egress.PinnedHTTP(via, "1.1.1.1:443").Do(req)
	if err != nil {
		return netip.Addr{}, errDNS
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/dns-message" {
		resp.Body.Close()
		return netip.Addr{}, errDNS
	}
	b, err := bounded(resp, 4096)
	if err != nil {
		return netip.Addr{}, errDNS
	}
	return answer(q, b)
}

func echo(ctx context.Context, via egress.Dialer, host string, expected netip.Addr) error {
	ip, err := resolve(ctx, via, host)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
	if err != nil {
		return errProbe
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := egress.PinnedHTTP(via, netip.AddrPortFrom(ip, 443).String()).Do(req)
	if err != nil {
		return errProbe
	}
	b, err := bounded(resp, 64)
	if err != nil {
		return err
	}
	observed, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || !egress.PublicIPv4(observed) {
		return errProbe
	}
	if observed != expected {
		return errIP
	}
	return nil
}

type sampleFunc func(context.Context, string, netip.Addr) error

// Short circuit on the first failure. Only the checker has a route before the
// lease exists. No observation can update the configured expected address.
func dual(ctx context.Context, expected netip.Addr, sample sampleFunc) error {
	if !egress.PublicIPv4(expected) {
		return errIP
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for _, host := range []string{"checkip.amazonaws.com", "api.ipify.org"} {
		go func() { results <- sample(ctx, host, expected) }()
	}
	for range 2 {
		select {
		case e := <-results:
			if e != nil {
				return e
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}
