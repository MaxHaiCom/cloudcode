package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

var errProbe = errors.New("隔离自检失败，未启用登录或模型")

// Probes never attach an account profile or use real history or file grants.
func probeHost(ctx context.Context, launch func(string) error) error {
	root, e := os.MkdirTemp("", "cloudcode-probe-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	h, e := newHost(root, filepath.Join(root, "state"), options{})
	if e != nil {
		return e
	}
	defer h.close()
	return h.hostSession(ctx, launch)
}

func probeGuest(sock string) (result error) {
	if err := supervise(); err != nil {
		return err
	}
	defer func() {
		if drainTree() != nil {
			result = errProfile
		}
	}()
	if e := checkGuest(sock); e != nil {
		return e
	}
	defer os.Remove(sock)
	if _, e := os.Readlink("/proc/self/fd/0"); e != nil {
		return errProbe
	}
	if st, e := os.Stdin.Stat(); e != nil || st.Mode()&os.ModeCharDevice == 0 || st.Sys().(*syscall.Stat_t).Rdev == 0 {
		return errProbe
	}
	d, e := os.MkdirTemp(runDir, "probe-")
	if e != nil {
		return errProbe
	}
	defer os.RemoveAll(d)
	config := filepath.Join(d, "config")
	ch, e := begin(sock, config)
	if e != nil {
		return e
	}
	defer ch.Close()
	if len(ch.Adapters) != 0 || ch.Rules != "" || ch.sessionInfo.Write || ch.Resume != "" || ch.Continue || len(ch.logs) != 0 {
		return errProbe
	}
	args, e := ch.args(guestPath, sock)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	call := func(opts ...string) ([]byte, error) {
		p := captureCommand(ctx, cliPath, opts...)
		p.Dir = d
		p.Env = guestEnv(d, config, ch.Project)
		return p.CombinedOutput()
	}
	version, e := call("--version")
	if e != nil || !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+ \(Claude Code\)$`).Match(bytes.TrimSpace(version)) {
		return errors.New("官方 CLI 版本检查失败")
	}
	// Confirm that the official binary also starts with the three real PTY
	// descriptors (the metadata and MCP checks deliberately capture output).
	tty := exec.CommandContext(ctx, cliPath, "--version")
	tty.Dir = d
	tty.Env = guestEnv(d, config, ch.Project)
	tty.Stdin = os.Stdin
	tty.Stdout = os.Stdout
	tty.Stderr = os.Stderr
	if tty.Run() != nil {
		return errProbe
	}
	status, _ := call("auth", "status", "--json")
	var account struct{ LoggedIn *bool }
	if json.Unmarshal(status, &account) != nil || account.LoggedIn == nil || *account.LoggedIn {
		return errors.New("空白登录目录检查失败")
	}
	fmt.Println("PTY 和空白登录状态检查通过")
	if os.WriteFile(filepath.Join(config, ".claude.json"), []byte(args[3]), 0600) != nil {
		return errProbe
	}
	out, e := call("mcp", "list")
	if e != nil || !bytes.Contains(out, []byte("mac:")) || !bytes.Contains(out, []byte("Connected")) {
		return errors.New("官方 CLI 未确认 Mac MCP 连接")
	}
	if e = ch.update(config, true); e != nil {
		return e
	}
	fmt.Println("官方 CLI 已连接 Mac MCP · 本次隔离自检未挂载账户或项目。远端网络由主机管理")
	return nil
}
