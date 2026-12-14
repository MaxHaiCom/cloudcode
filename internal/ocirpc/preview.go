package ocirpc

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

//go:embed wk/preview.swift
var renderer []byte
var previewSlot = make(chan struct{}, 1)

// Deny IP sockets in the renderer process tree while preserving the system
// IPC WebKit requires. The content policy separately controls web resources.
const offlineProfile = `(version 1)(allow default)(deny network-outbound (remote ip "*:*"))(deny network-bind (local ip "*:*"))(deny network-inbound (local ip "*:*"))`

var errPreview = errors.New("离线预览失败，请确认已授权 UTF-8 HTML 和 Mac Swift 工具链")

func Preview(ctx context.Context, s Files, path string) (json.RawMessage, error) {
	if runtime.GOOS != "darwin" || ctx.Err() != nil {
		return nil, errPreview
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".html", ".htm":
	default:
		return nil, errPreview
	}
	select {
	case previewSlot <- struct{}{}:
		defer func() { <-previewSlot }()
	default:
		return nil, errPreview
	}
	html, hash, e := s.Read(path)
	if e != nil || len(html) > 256<<10 || hash != sha(html) {
		return nil, errPreview
	}
	dir, e := os.MkdirTemp("", "cloudcode-render-")
	if e != nil {
		return nil, errPreview
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "preview.swift")
	if os.WriteFile(script, renderer, 0600) != nil {
		return nil, errPreview
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", offlineProfile, "/usr/bin/swift", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "LANG=en_US.UTF-8"}
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(html)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	if cmd.Run() != nil || ctx.Err() != nil || out.Len() > 128<<10 {
		return nil, errPreview
	}
	var result []struct{ Viewport int }
	if json.Unmarshal(out.Bytes(), &result) != nil || len(result) != 2 || result[0].Viewport != 390 || result[1].Viewport != 1280 {
		return nil, errPreview
	}
	return json.Marshal(map[string]any{"sha256": hash, "views": json.RawMessage(out.Bytes())})
}
