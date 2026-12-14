package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

type dialFunc func(context.Context, string) (net.Conn, error)

func (f dialFunc) DialContext(c context.Context, a string) (net.Conn, error) { return f(c, a) }

func TestDestinationsCannotReachHostOrSpecialUse(t *testing.T) {
	bad := []string{"localhost:443", "127.0.0.1:10818", "10.1.2.3:22", "192.168.127.1:80", "100.64.0.1:80", "169.254.169.254:80", "0.0.0.0:80", "224.0.0.1:80", "240.0.0.1:80", "[::1]:80", "[::ffff:8.8.8.8]:80", "198.18.0.1:80", "192.0.0.9:80", "203.0.113.1:80", "8.8.8.8:0", "8.8.8.8:443\r\nX:y"}
	for _, a := range bad {
		if Destination(a) == nil {
			t.Errorf("accepted %s", a)
		}
	}
	if Destination("1.1.1.1:443") != nil || !PublicIPv4(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public IPv4 rejected")
	}
	for _, p := range []string{"http://127.0.0.1:80", "localhost:80", "192.168.1.1:80", "1.1.1.1:443"} {
		if _, e := NewProxy(p); e == nil {
			t.Errorf("accepted proxy %s", p)
		}
	}
}

func startProxy(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	addresses := []string{"127.0.0.1:0"}
	if configured := os.Getenv("VM_TEST_PROXY_ADDRS"); configured != "" {
		addresses = strings.Split(configured, ",")
	}
	var l net.Listener
	var e error
	for _, address := range addresses {
		l, e = net.Listen("tcp", address)
		if e == nil {
			break
		}
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); handler(c) }()
		}
	}()
	return l.Addr().String()
}
func readConnect(c net.Conn) string {
	r := bufio.NewReader(c)
	first, _ := r.ReadString('\n')
	for {
		line, e := r.ReadString('\n')
		if e != nil || line == "\r\n" {
			break
		}
	}
	return first
}

func TestRealTunnelRevocationAndDefaultClosed(t *testing.T) {
	requests := make(chan string, 4)
	p, _ := NewProxy(startProxy(t, func(c net.Conn) { requests <- readConnect(c); fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n"); io.Copy(c, c) }))
	g := NewGate(p, 2)
	defer g.Revoke("test end")
	if _, e := g.DialContext(context.Background(), "1.1.1.1:443"); !errors.Is(e, ErrClosed) {
		t.Fatal("gate starts open")
	}
	g.Grant(time.Second)
	c, e := g.DialContext(context.Background(), "1.1.1.1:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "hello" {
		t.Fatalf("real tunnel: %q %v", b, e)
	}
	if got := <-requests; got != "CONNECT 1.1.1.1:443 HTTP/1.1\r\n" {
		t.Fatal(got)
	}
	g.Revoke("fault")
	if _, e = c.Write([]byte("leak")); e == nil {
		t.Fatal("old stream writable after revoke")
	}
	if _, e = c.Read(b); e == nil {
		t.Fatal("old stream readable after revoke")
	}
	if g.Status().Active != 0 {
		t.Fatal("flow not removed")
	}
	if _, e = g.DialContext(context.Background(), "1.1.1.1:443"); !errors.Is(e, ErrClosed) {
		t.Fatal("new flow after revoke")
	}
}

func TestLateDialCannotJoinNextGeneration(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	a, b := net.Pipe()
	defer b.Close()
	g := NewGate(dialFunc(func(context.Context, string) (net.Conn, error) { close(started); <-finish; return a, nil }), 2)
	defer g.Revoke("end")
	g.Grant(time.Second)
	result := make(chan error, 1)
	go func() { _, e := g.DialContext(context.Background(), "1.1.1.1:443"); result <- e }()
	<-started
	g.Revoke("changed")
	g.Grant(time.Second)
	close(finish)
	if !errors.Is(<-result, ErrClosed) {
		t.Fatal("late old dial admitted")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := b.Read(make([]byte, 1)); e != io.EOF {
		t.Fatalf("late socket not closed: %v", e)
	}
}

func TestLeaseExpiryClosesExistingSocket(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	g := NewGate(dialFunc(func(context.Context, string) (net.Conn, error) { return a, nil }), 1)
	defer g.Revoke("end")
	g.Grant(50 * time.Millisecond)
	c, e := g.DialContext(context.Background(), "1.1.1.1:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := b.Read(make([]byte, 1)); e != io.EOF {
		t.Fatalf("expiry did not close socket: %v", e)
	}
	if g.Status().Open {
		t.Fatal("expired lease still open")
	}
}

func TestProbeRaceCannotUndoPause(t *testing.T) {
	g := NewGate(dialFunc(func(context.Context, string) (net.Conn, error) { return nil, errors.New("unused") }), 1)
	started, finish := make(chan struct{}), make(chan struct{})
	v := NewVerifier(g, func(context.Context) error { close(started); <-finish; return nil })
	result := make(chan error, 1)
	go func() { result <- v.Check(context.Background()) }()
	<-started
	v.Pause()
	close(finish)
	if !errors.Is(<-result, ErrClosed) || g.Status().Open {
		t.Fatal("stale health check reopened gate")
	}
}

func TestProxyNeverFallsBackAndCancellationInterruptsHandshake(t *testing.T) {
	for _, response := range []string{"HTTP/1.1 502 Bad Gateway\r\n\r\n", "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("x", 20000) + "\r\n\r\n"} {
		p, _ := NewProxy(startProxy(t, func(c net.Conn) { readConnect(c); fmt.Fprint(c, response) }))
		if c, e := p.DialContext(context.Background(), "1.1.1.1:443"); e == nil {
			c.Close()
			t.Fatal("bad proxy response accepted")
		}
	}
	accepted := make(chan struct{})
	p, _ := NewProxy(startProxy(t, func(c net.Conn) { readConnect(c); close(accepted); io.Copy(io.Discard, c) }))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := p.DialContext(ctx, "1.1.1.1:443"); done <- e }()
	<-accepted
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancel accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("handshake was not interrupted")
	}
}

func TestProbeFailureRevokesAndFlowLimitIsEnforced(t *testing.T) {
	g := NewGate(dialFunc(func(context.Context, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { io.Copy(io.Discard, b); b.Close() }()
		return a, nil
	}), 1)
	defer g.Revoke("end")
	g.Grant(time.Second)
	c, e := g.DialContext(context.Background(), "1.1.1.1:443")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, e = g.DialContext(context.Background(), "1.1.1.1:443"); e == nil {
		t.Fatal("flow cap bypassed")
	}
	v := NewVerifier(g, func(context.Context) error { return errors.New("wrong exit") })
	if e = v.Check(context.Background()); e == nil || g.Status().Open {
		t.Fatal("failure not closed")
	}
	if _, e = c.Write([]byte("x")); e == nil {
		t.Fatal("failure retained active stream")
	}
}
