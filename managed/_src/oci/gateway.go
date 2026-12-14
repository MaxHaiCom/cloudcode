package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
)

// Only a separately compiled ocic_web binary can widen the desktop allowlist.
var browserHost = func(string) bool { return false }

var errBlocked = errors.New("connection not allowed")

// Constrain the CONNECT authority, not the encrypted application payload.
// Do not forward the caller's HTTP headers or accept origin-form requests.
func authority(r *bufio.Reader) (string, error) {
	total := 0
	line := func() string {
		b, e := r.ReadSlice('\n')
		total += len(b)
		if e != nil || total > 8192 || len(b) < 2 || b[len(b)-2] != '\r' {
			return ""
		}
		for _, c := range b[:len(b)-2] {
			if c < 32 || c > 126 {
				return ""
			}
		}
		return string(b)
	}
	req := strings.Split(line(), " ")
	if len(req) != 3 || req[0] != "CONNECT" || req[2] != "HTTP/1.1\r\n" {
		return "", errBlocked
	}
	dst := strings.ToLower(req[1])
	switch dst {
	case "api.anthropic.com:443", "platform.claude.com:443", "claude.ai:443", "claude.com:443":
	default:
		if !browserHost(dst) {
			return "", errBlocked
		}
	}
	seen := false
	for {
		h := line()
		if h == "\r\n" {
			break
		}
		key, value, ok := strings.Cut(h, ":")
		if !ok {
			return "", errBlocked
		}
		switch strings.ToLower(key) {
		case "host":
			if seen || !strings.EqualFold(strings.TrimSpace(value), dst) {
				return "", errBlocked
			}
			seen = true
		case "user-agent", "proxy-connection", "connection", "accept":
		default:
			return "", errBlocked
		}
	}
	if !seen {
		return "", errBlocked
	}
	return strings.TrimSuffix(dst, ":443"), nil
}

func relay(c net.Conn, r *bufio.Reader, up net.Conn) {
	// Forwarding workers must close both ends when either direction goes away.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(up, r)
		up.Close()
		c.Close()
	}()
	_, _ = io.Copy(c, up)
	c.Close()
	up.Close()
	<-done
}

type lookupFunc func(context.Context, egress.Dialer, string) (netip.Addr, error)

func handle(ctx context.Context, c net.Conn, g *egress.Gate, epoch uint64, lookup lookupFunc, fail func(error)) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	r := bufio.NewReaderSize(c, 4096)
	host, err := authority(r)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	alive := func() bool { s := g.Status(); return ctx.Err() == nil && s.Open && s.Epoch == epoch }
	if !alive() {
		fail(egress.ErrClosed)
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	ip, err := lookup(dialCtx, g, host)
	if err != nil || !egress.PublicIPv4(ip) {
		fail(errDNS)
		return
	}
	if !alive() {
		fail(egress.ErrClosed)
		return
	}
	up, err := g.DialContext(dialCtx, netip.AddrPortFrom(ip, 443).String())
	if err != nil {
		fail(errors.New("approved destination unavailable"))
		return
	}
	defer up.Close()
	if !alive() {
		fail(egress.ErrClosed)
		return
	}
	if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if c.SetDeadline(time.Time{}) != nil {
		return
	}
	relay(c, r, up)
}

// One session, one lease generation. No automatic retry, no Resume endpoint.
// Keep the listener in this process so a new connection cannot reactivate it.
func serve(parent context.Context, l *net.UnixListener, g *egress.Gate, v *egress.Verifier, peer func(*net.UnixConn) bool, interval time.Duration, lookup lookupFunc) error {
	ctx, cancel := context.WithCancelCause(parent)
	state := g.Status()
	var once sync.Once
	fail := func(err error) { once.Do(func() { v.Pause(); cancel(err); l.Close() }) }
	onCancel := context.AfterFunc(parent, func() { fail(parent.Err()) })
	defer onCancel()
	var workers sync.WaitGroup
	defer func() { fail(egress.ErrClosed); workers.Wait() }()
	if !state.Open || parent.Err() != nil {
		return egress.ErrClosed
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		tick := time.NewTicker(interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if s := g.Status(); !s.Open || s.Epoch != state.Epoch {
					fail(egress.ErrClosed)
					return
				}
				if err := v.Check(ctx); err != nil {
					fail(err)
					return
				}
				if s := g.Status(); !s.Open || s.Epoch != state.Epoch {
					fail(egress.ErrClosed)
					return
				}
			}
		}
	}()
	slots := make(chan struct{}, 24)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			return errors.New("private listener closed")
		}
		if !peer(c) || ctx.Err() != nil {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				handle(ctx, c, g, state.Epoch, lookup, fail)
			}()
		default:
			c.Close()
		}
	}
}
