//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Original macOS CLI, fresh config, no credentials and no model call.
// Inspect only connection status, never stdout from a real user profile.
func TestOfficialMCP(t *testing.T) {
	cli, bin := os.Getenv("OCIC_TEST_CLAUDE"), os.Getenv("OCIC_TEST_BIN")
	if !filepath.IsAbs(cli) || !filepath.IsAbs(bin) {
		t.Fatal("need absolute fixture executables")
	}
	root := t.TempDir()
	h, e := newHost(root, filepath.Join(root, "state"), options{})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	e = h.hostSession(ctx, func(s string) error {
		config := filepath.Join(root, "cfg")
		ch, e := begin(s, config)
		if e != nil {
			return e
		}
		defer ch.Close()
		args, e := ch.args(bin, s)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(config, ".claude.json"), []byte(args[3]), 0600); e != nil {
			return e
		}
		p := exec.CommandContext(ctx, cli, "mcp", "list")
		p.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root, "TMPDIR=" + root, "CLAUDE_CONFIG_DIR=" + config, "CLAUDE_CODE_PROJECT_DIR_NAME=" + ch.Project,
			"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "DISABLE_AUTOUPDATER=1", "HTTP_PROXY=http://127.0.0.1:1", "HTTPS_PROXY=http://127.0.0.1:1"}
		p.Dir = root
		out, e := p.CombinedOutput()
		if e != nil || !bytes.Contains(out, []byte("mac:")) || !bytes.Contains(out, []byte("Connected")) {
			t.Logf("mcp list exit %v, %d bytes, pending=%t, failed=%t, missing=%t", e, len(out), bytes.Contains(out, []byte("Pending")), bytes.Contains(out, []byte("Failed")), bytes.Contains(out, []byte("No MCP")))
			return errors.New("official MCP health check did not report Connected")
		}
		return ch.update(config, true)
	})
	if e != nil {
		t.Fatal(e)
	}
}
