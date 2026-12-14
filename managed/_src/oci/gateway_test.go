package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
)

type dialTest func(context.Context, string) (net.Conn, error)

func (f dialTest) DialContext(ctx context.Context, s string) (net.Conn, error) { return f(ctx, s) }

func unixPairPath(t *testing.T) (string, *net.UnixListener) {
	t.Helper()
	dir, err := os.MkdirTemp("", "og")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return path, l
}

// The CLI and mapped Chromium share a CONNECT parser, but not a policy.
// Exercise actual authorities from the Primary checks through the parser.
// This is a regression test, not proof that the remote sites are reachable.
func TestClaudeEndpointScopes(t *testing.T) {
	web := socketPath == "/run/ociwebgate/connect.sock"
	if !web && socketPath != "/run/ociexit/connect.sock" {
		t.Fatalf("unrecognised gateway socket %q", socketPath)
	}
	for _, group := range []struct {
		name  string
		allow bool
		hosts []string
	}{
		{"shared", true, []string{
			"claude.ai", "claude.com", "platform.claude.com", "api.anthropic.com",
		}},
		{"browser", web, []string{
			"api.ipify.org", "checkip.amazonaws.com", "challenges.cloudflare.com",
			"js.hcaptcha.com", "api.hcaptcha.com", "newassets.hcaptcha.com",
			"assets-proxy.anthropic.com", "s-cdn.anthropic.com", "www.claudeusercontent.com",
		}},
		{"outside-scope", false, []string{
			"bridge.claudeusercontent.com", "example.frame.claudeusercontent.com",
			"mcp-proxy.anthropic.com", "sso.claude.com", "localhost", "169.254.169.254",
		}},
	} {
		for _, host := range group.hosts {
			t.Run(group.name+"/"+host, func(t *testing.T) {
				for _, c := range []struct {
					addr, header string
					allow        bool
				}{
					{host + ":443", host + ":443", group.allow},
					{host + ":443", "other.invalid:443", false},
					{host + ":80", host + ":80", false},
					{host + ".invalid:443", host + ".invalid:443", false},
				} {
					req := "CONNECT " + c.addr + " HTTP/1.1\r\nHost: " + c.header + "\r\n\r\n"
					got, err := authority(bufio.NewReader(strings.NewReader(req)))
					if (err == nil) != c.allow || c.allow && got != host {
						t.Errorf("CONNECT %s Host %s: got %q err=%v wantAllowed=%t", c.addr, c.header, got, err, c.allow)
					}
				}
			})
		}
	}
}

func TestPreviewRequiresBrowserGate(t *testing.T) {
	for _, addr := range []string{
		"www.claudeusercontent.com:443", "www.claudeusercontent.com:80",
		"claudeusercontent.com:443", "fake.claudeusercontent.com:443",
		"www.claudeusercontent.com.attacker.net:443", "www.claudeusercontent.com.:443",
		"www.claudeusercontent.com:443@evil.test", "www.claudeusercontent.com:8443",
	} {
		req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
		want := socketPath == "/run/ociwebgate/connect.sock" && addr == "www.claudeusercontent.com:443"
		host, err := authority(bufio.NewReader(strings.NewReader(req)))
		if (err == nil) != want || (want && host != "www.claudeusercontent.com") {
			t.Errorf("%s: host=%q err=%v wantAllowed=%v", addr, host, err, want)
		}
	}
}

func TestExitDriftClosesOldAndRefusesNew(t *testing.T) {
	path, l := unixPairPath(t)
	var dials atomic.Int32
	g := egress.NewGate(dialTest(func(ctx context.Context, dst string) (net.Conn, error) {
		if dst != "1.1.1.1:443" {
			t.Error("not approved address")
			return nil, errBlocked
		}
		dials.Add(1)
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}), 4)
	var calls atomic.Int32
	trigger := make(chan struct{})
	v := egress.NewVerifier(g, func(ctx context.Context) error {
		if calls.Add(1) == 2 {
			select {
			case <-trigger:
				return errIP
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := v.Check(ctx); err != nil {
		t.Fatal(err)
	}
	lookup := func(_ context.Context, _ egress.Dialer, h string) (netip.Addr, error) {
		if h != "api.anthropic.com" {
			t.Error("unexpected host")
		}
		return netip.MustParseAddr("1.1.1.1"), nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, l, g, v, func(c *net.UnixConn) bool {
			if runtime.GOOS != "linux" {
				return true
			}
			uid := uint32(os.Geteuid())
			return peerOK(c, uid) && !peerOK(c, uid+1)
		}, 20*time.Millisecond, lookup)
	}()
	connect := func(req string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		return c
	}
	bad := connect("CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n")
	line, _ := bufio.NewReader(bad).ReadString('\n')
	if !strings.Contains(line, "403") || dials.Load() != 0 {
		t.Fatal("bad authority reached dialer", line)
	}
	c := connect("CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\nPING")
	r := bufio.NewReader(c)
	for _, want := range []string{"HTTP/1.1 200 Connection Established\r\n", "\r\n"} {
		if got, err := r.ReadString('\n'); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	var echo [4]byte
	if _, err := io.ReadFull(r, echo[:]); err != nil || string(echo[:]) != "PING" {
		t.Fatal("tunnel", err)
	}
	close(trigger)
	if _, err := r.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatal("old connection not torn down", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, errIP) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}
	if c2, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c2.Close()
		t.Fatal("new tunnel after drift")
	}
	if !errors.Is(v.Check(ctx), egress.ErrClosed) || calls.Load() != 2 || dials.Load() != 1 || g.Status().Open || g.Status().Active != 0 {
		t.Fatal("automatic reopen")
	}
}

func TestInFlightOKCannotRestoreStoppedService(t *testing.T) {
	_, l := unixPairPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := egress.NewGate(nil, 2)
	if e := g.Grant(time.Second); e != nil {
		t.Fatal(e)
	}
	began := make(chan struct{})
	v := egress.NewVerifier(g, func(ctx context.Context) error { close(began); <-ctx.Done(); return nil })
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, l, g, v, func(*net.UnixConn) bool { return false }, time.Millisecond, resolve)
	}()
	select {
	case <-began:
	case <-time.After(time.Second):
		t.Fatal("check not entered")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server stuck on cancellation")
	}
	if g.Status().Open || v.Check(context.Background()) != egress.ErrClosed {
		t.Fatal("late approval")
	}
}

func TestLocalEnginePin(t *testing.T) {
	var hits atomic.Int32
	token := strings.Repeat("x", 32)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := func() (string, string, bool) {
			r.Header.Set("Authorization", r.Header.Get("Proxy-Authorization"))
			return r.BasicAuth()
		}()
		if !ok || u != token || p != token || r.Method != "CONNECT" || r.Host != "1.1.1.1:443" {
			t.Error("wrong proxy identity/destination")
		}
		hits.Add(1)
		w.WriteHeader(403)
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	b, _ := json.Marshal(map[string]string{"ServerName": "127.0.0.1", "Certificate": string(cert), "Username": token, "Password": token})
	p, err := pinned(strings.NewReader(string(b)), server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.DialContext(context.Background(), "1.1.1.1:443")
	var status *egress.ProxyStatusError
	if !errors.As(err, &status) || status.Code != 403 || hits.Load() != 1 {
		t.Fatal("did not use pinned local proxy", err)
	}
	b[0] = '?'
	if _, e := pinned(strings.NewReader(string(b)), server.Listener.Addr().String()); e == nil {
		t.Fatal("bad identity accepted")
	}
}

func TestBadResolverCannotDial(t *testing.T) {
	var dials atomic.Int32
	g := egress.NewGate(dialTest(func(context.Context, string) (net.Conn, error) { dials.Add(1); return nil, errBlocked }), 4)
	defer g.Revoke("test")
	if e := g.Grant(time.Second); e != nil {
		t.Fatal(e)
	}
	a, b := net.Pipe()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	failed := make(chan error, 1)
	go handle(ctx, a, g, g.Status().Epoch, func(context.Context, egress.Dialer, string) (netip.Addr, error) {
		return netip.MustParseAddr("169.254.169.254"), nil
	}, func(e error) { failed <- e })
	io.WriteString(b, "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	select {
	case e := <-failed:
		if !errors.Is(e, errDNS) || dials.Load() != 0 {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("missing refusal")
	}
}
