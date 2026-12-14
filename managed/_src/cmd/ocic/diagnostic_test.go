package main

import (
	"bufio"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOrderDiagnostics(t *testing.T) {
	for _, k := range diagnosticWords {
		payload := "fixture-private " + k.phrase + " fixture-private"
		for i := -1; i <= len(payload); i++ {
			d := new(orderDiagnostic)
			if i < 0 {
				for _, b := range []byte(payload) {
					d.Write([]byte{b})
				}
			} else {
				d.Write([]byte(payload[:i]))
				d.Write([]byte(payload[i:]))
			}
			err := d.reason("")
			if d.code.Load() != k.code || errors.Is(err, orderHandshake) != (k.code == 4) || strings.Contains(err.Error(), "fixture-private") || strings.Contains(d.partial, "fixture-private") {
				t.Fatal(i, k.phrase, err)
			}
		}
	}
	d := new(orderDiagnostic)
	for _, r := range []string{"ORDER_BASELINE", "ORDER_FAILED", "fixture-private"} {
		if e := d.reason(r); errors.Is(e, orderHandshake) || strings.Contains(e.Error(), "fixture-private") {
			t.Fatal(e)
		}
	}
}

func TestSingleAdapterDisconnect(t *testing.T) {
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	exe := filepath.Join(dir, "adapter")
	// The first process ignores its stdin. The second sends its final line
	// slowly after receiving EOF, when the client is still reading.
	script := "#!/bin/sh\necho $$\nif [ -e finish ]; then /bin/cat >/dev/null; /bin/sleep 3; echo complete; else exec /bin/sleep 30; fi\n"
	if e := os.WriteFile(exe, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	e = withHost(t, options{adapters: map[string]string{"probe": exe}}, func(h *host, s, cfg string) error {
		ch, e := begin(s, cfg)
		if e != nil {
			return e
		}
		defer ch.Close()
		for _, half := range []bool{false, true} {
			if half {
				if e := os.WriteFile(filepath.Join(dir, "finish"), nil, 0600); e != nil {
					return e
				}
			}
			c, e := dialRole(s, "probe")
			if e != nil {
				return e
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(8 * time.Second))
			r := bufio.NewReader(c)
			line, e := r.ReadString('\n')
			if e != nil {
				return e
			}
			pid, e := strconv.Atoi(strings.TrimSpace(line))
			if e != nil || pid <= 1 {
				return invalid
			}
			if half {
				if e = c.(*net.UnixConn).CloseWrite(); e != nil {
					return e
				}
				response, e := r.ReadString('\n')
				if e != nil || response != "complete\n" {
					return errors.New("truncated final response")
				}
			} else {
				c.Close()
				until := time.Now().Add(2 * time.Second)
				for syscall.Kill(pid, 0) != syscall.ESRCH {
					if time.Now().After(until) {
						return errors.New("adapter survived disconnect")
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			if e := ch.update(cfg, false); e != nil {
				return e
			}
		}
		return ch.update(cfg, true)
	})
	if e != nil {
		t.Fatal(e)
	}
}
