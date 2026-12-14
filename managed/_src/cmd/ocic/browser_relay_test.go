//go:build integration

package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	if len(os.Args) == 3 && os.Args[1] == "_arm" {
		main()
		os.Exit(0)
	}
}

func TestRemoteArmsPeer(t *testing.T) {
	sock := os.Getenv("OCIC_TEST_SOCKET")
	if sock == "" || os.Getenv("OCIC_TEST_ROUND") != "5" || os.Getpid() != 1 || checkNS() != nil {
		t.Fatal("isolated peer required")
	}
	d := t.TempDir()
	ch, e := begin(sock, d)
	if e != nil {
		t.Fatal(e)
	}
	defer ch.Close()
	if len(ch.Adapters) != 4 {
		t.Fatal("grants")
	}
	// Each device has its own socket. Exercise simultaneous requests within
	// the same guest deadline rather than spending it on four serial startups.
	t.Run("devices", func(t *testing.T) {
		for _, target := range ch.Adapters {
			target := target
			t.Run(target, func(t *testing.T) {
				t.Parallel()
				c, e := dialRole(sock, target)
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				_, e = io.WriteString(c, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"chrome_preview","arguments":{"html":"<details><summary>Device</summary>OCIC_REMOTE_PASS</details>","click":0}}}
`)
				if e != nil {
					t.Fatal(e)
				}
				r := bufio.NewReader(c)
				for _, word := range []string{"protocolVersion", "chrome_preview", "OCIC_REMOTE_PASS"} {
					s, e := r.ReadString('\n')
					if e != nil || !strings.Contains(s, word) {
						t.Fatal(target, "missing", word, e)
					}
				}
				c.Close()
				t.Log("REMOTE_ARM_OK", target)
			})
		}
	})
	if e := ch.update(d, true); e != nil {
		t.Fatal(e)
	}
}

func TestPrimaryArms(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	o, e := parse([]string{"--arm", "cloud", "--arm", "workstation", "--arm", "peer-mac", "--arm", "peer-win"})
	if e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, t.TempDir(), o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	e = h.hostSession(context.Background(), func(sock string) error {
		p := exec.Command("python3", os.Getenv("OCIC_TEST_RUNNER"), sock, "5")
		p.Stdout = os.Stdout
		p.Stderr = os.Stderr
		return p.Run()
	})
	if e != nil {
		t.Fatal(e)
	}
}
