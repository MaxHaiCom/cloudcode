package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSBoundToQuestionAndPublicAddress(t *testing.T) {
	name := dnsmessage.MustNewName("api.anthropic.com.")
	alias := dnsmessage.MustNewName("edge.example.")
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	addr := func(n dnsmessage.Name, v [4]byte) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: v}}
	}
	cname := func(a, b dnsmessage.Name) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: a, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: b}}
	}
	public := [4]byte{1, 1, 1, 1}
	good := addr(alias, public)
	link := cname(name, alias)
	for _, v := range []struct {
		name    string
		records []dnsmessage.Resource
		pass    bool
	}{
		{"valid", []dnsmessage.Resource{good, link}, true},
		{"unbound", []dnsmessage.Resource{good}, false},
		{"metadata", []dnsmessage.Resource{link, addr(alias, [4]byte{169, 254, 169, 254})}, false},
		{"mixed", []dnsmessage.Resource{link, good, addr(alias, [4]byte{10, 1, 2, 3})}, false},
		{"cycle", []dnsmessage.Resource{link, cname(alias, name)}, false},
		{"ambiguous", []dnsmessage.Resource{link, addr(name, public), good}, false},
		{"empty", nil, false},
	} {
		t.Run(v.name, func(t *testing.T) {
			m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}, Answers: v.records}
			wire, e := m.Pack()
			if e != nil {
				t.Fatal(e)
			}
			got, e := answer(q, wire)
			if (e == nil) != v.pass || v.pass && got != netip.AddrFrom4(public) {
				t.Fatal("DNS validation", got, e)
			}
			if v.pass {
				for _, h := range []dnsmessage.Header{{Response: true, Truncated: true}, {Response: true, ID: 3}, {Response: true, RCode: dnsmessage.RCodeNameError}, {}} {
					m.Header = h
					b, e := m.Pack()
					if e != nil {
						t.Fatal(e)
					}
					if _, e = answer(q, b); e == nil {
						t.Fatal("bad header")
					}
				}
				other := q
				other.Name = alias
				if _, e := answer(other, wire); e == nil {
					t.Fatal("wrong question")
				}
			}
		})
	}
}

func TestTwoIndependentSamples(t *testing.T) {
	ip := netip.MustParseAddr("1.1.1.1")
	seen := make(chan string, 2)
	if e := dual(context.Background(), ip, func(_ context.Context, host string, want netip.Addr) error {
		if want != ip {
			t.Error("expected address changed")
		}
		seen <- host
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if len(seen) != 2 || <-seen == <-seen {
		t.Fatal("need two sources")
	}
	if e := dual(context.Background(), ip, func(ctx context.Context, h string, _ netip.Addr) error {
		if h == "api.ipify.org" {
			return errIP
		}
		<-ctx.Done()
		return ctx.Err()
	}); !errors.Is(e, errIP) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := dual(ctx, ip, func(ctx context.Context, _ string, _ netip.Addr) error { <-ctx.Done(); return ctx.Err() }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestBoundedNoRedirect(t *testing.T) {
	for _, v := range []struct {
		status int
		s      string
		ok     bool
	}{{200, "abc", true}, {302, "abc", false}, {200, "abcd", false}, {500, "", false}} {
		resp := &http.Response{StatusCode: v.status, ContentLength: -1, Body: io.NopCloser(strings.NewReader(v.s))}
		b, e := bounded(resp, 3)
		if (e == nil) != v.ok || v.ok && string(b) != v.s {
			t.Fatal(v)
		}
	}
}

func TestAuthority(t *testing.T) {
	allowed := "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n"
	for _, bad := range []string{"169.254.169.254:443", "localhost:443", "api.anthropic.com:80", "evilapi.anthropic.com:443", "api.anthropic.com.evil:443", "[::1]:443", "api.anthropic.com:0443", "api.anthropic.com:443/", "api.anthropic.com.:443", "api.anthropic.com:443@evil"} {
		s := strings.ReplaceAll(allowed, "api.anthropic.com:443", bad) + "\r\n"
		if _, e := authority(bufio.NewReader(strings.NewReader(s))); e == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, s := range []string{allowed, allowed + "Host: api.anthropic.com:443\r\n\r\n", allowed + "Transfer-Encoding: chunked\r\n\r\n", allowed + "Content-Length: 0\r\n\r\n", allowed + "Proxy-Authorization: foo\r\n\r\n", allowed + "User-Agent: " + strings.Repeat("a", 9000) + "\r\n\r\n", strings.Replace(allowed, "CONNECT", "GET", 1) + "\r\n", strings.Replace(allowed, "Host: api.", "Host: bad.", 1) + "\r\n"} {
		if _, e := authority(bufio.NewReader(strings.NewReader(s))); e == nil {
			t.Fatal("untrusted header")
		}
	}
	for _, h := range []string{"api.anthropic.com", "claude.ai", "platform.claude.com", "claude.com"} {
		s := strings.ReplaceAll(allowed, "api.anthropic.com", h) + "Proxy-Connection: Keep-Alive\r\n\r\n"
		if host, e := authority(bufio.NewReader(strings.NewReader(s))); e != nil || host != h {
			t.Fatal(host, e)
		}
	}
}

func TestInvalidConfigurationNeverOpens(t *testing.T) {
	for _, args := range []string{"", "verify", "verify --proxy 127.0.0.1:1 --expected 10.0.0.1", "verify --proxy 8.8.8.8:88 --expected 1.1.1.1", "verify --proxy localhost:99 --expected 1.1.1.1", "serve --expected 1.1.1.1 --proxy 127.0.0.1:8888"} {
		if err := run(context.Background(), strings.Fields(args), strings.NewReader("")); !errors.Is(err, errConfig) {
			t.Fatal(args, err)
		}
	}
	if _, err := pinned(strings.NewReader("{}"), "127.0.0.1:1234"); !errors.Is(err, errConfig) {
		t.Fatal("empty identity")
	}
}
