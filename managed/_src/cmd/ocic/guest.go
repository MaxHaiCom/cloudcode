package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const cliPath = "/usr/local/bin/claude"
const loopProxy = "127.0.0.1:18080"

var unsafeGuest = errors.New("未通过云端隔离环境检查，拒绝启动 Claude")

// The kernel namespace and the trusted socket bridge must be provisioned by
// the administrator. Environment variables alone are never an isolation check.
func checkNS() error {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		return unsafeGuest
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return unsafeGuest
	}
	for _, field := range []string{"NoNewPrivs:\t1\n", "CapEff:\t0000000000000000\n", "CapBnd:\t0000000000000000\n"} {
		if !strings.Contains(string(b), field) {
			return unsafeGuest
		}
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Name != "lo" || ifs[0].Flags&(net.FlagLoopback|net.FlagUp) != net.FlagLoopback|net.FlagUp {
		return unsafeGuest
	}
	return nil
}

func checkGuest(sock string) error {
	if os.Getpid() <= 1 || os.Getppid() != 1 || !sockPattern.MatchString(sock) || checkNS() != nil {
		return unsafeGuest
	}
	u, err := user.Current()
	if err != nil || u.Username != "ocic" {
		return unsafeGuest
	}
	var st syscall.Statfs_t
	if syscall.Statfs(runDir, &st) != nil || st.Type != 0x01021994 {
		return unsafeGuest
	}
	for _, p := range []string{runDir, sock} {
		s, e := os.Lstat(p)
		if e != nil || s.Mode()&os.ModeSymlink != 0 || int(s.Sys().(*syscall.Stat_t).Uid) != os.Getuid() || s.Mode().Perm()&0077 != 0 {
			return unsafeGuest
		}
		if p == runDir && (!s.IsDir() || s.Mode().Perm() != 0700) || p == sock && s.Mode()&os.ModeSocket == 0 {
			return unsafeGuest
		}
	}
	for _, p := range []string{guestPath, cliPath} {
		s, e := os.Lstat(p)
		if e != nil || !s.Mode().IsRegular() || s.Sys().(*syscall.Stat_t).Uid != 0 || s.Mode().Perm()&0022 != 0 || s.Mode().Perm()&0001 == 0 {
			return unsafeGuest
		}
	}
	return nil
}

// Require an actual CONNECT and a publicly valid TLS identity. Send neither
// a prompt nor an authorization header. ociexit performs the separate IP gate.
func gatewayReady() error {
	const target = "api.anthropic.com"
	errGate := errors.New("受控出口或目标证书不可用，未启动 Claude")
	c, err := net.DialTimeout("tcp4", loopProxy, 3*time.Second)
	if err != nil {
		return errGate
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	if _, err = fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", target, target); err != nil {
		return errGate
	}
	r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil || r.StatusCode != 200 {
		return errGate
	}
	if tls.Client(c, &tls.Config{ServerName: target, MinVersion: tls.VersionTLS12}).Handshake() != nil {
		return errGate
	}
	return nil
}
func guestEnv(home, config, id string) []string {
	return []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "TERM=xterm-256color", "LANG=C.UTF-8",
		"CLAUDE_CONFIG_DIR=" + config, "CLAUDE_CODE_PROJECT_DIR_NAME=" + id, "DISABLE_AUTOUPDATER=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1",
		"HTTP_PROXY=http://" + loopProxy, "HTTPS_PROXY=http://" + loopProxy}
}

func guest(sock string, login bool) (result error) {
	if err := checkGuest(sock); err != nil {
		return err
	}
	defer os.Remove(sock)
	if err := gatewayReady(); err != nil {
		return err
	}
	d, err := os.MkdirTemp(runDir, "s-")
	if err != nil {
		return unsafeGuest
	}
	defer os.RemoveAll(d)
	work, config := filepath.Join(d, "work"), filepath.Join(runDir, "profile")
	if os.Mkdir(work, 0700) != nil {
		return unsafeGuest
	}
	// The separate namespace init reaps orphans and exits with this guest.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)
	profile, e := openProfile(config)
	if e != nil {
		return e
	}
	defer func() {
		if profile.close() != nil {
			result = errProfile
		}
	}()
	env := guestEnv(d, config, digest([]byte("login")))
	if login {
		loginCtx, stopLogin := context.WithTimeout(ctx, 10*time.Minute)
		defer stopLogin()
		p := exec.CommandContext(loginCtx, cliPath, "auth", "login", "--claudeai")
		p.Dir = work
		p.Env = env
		p.Stdin = os.Stdin
		p.Stdout = os.Stdout
		p.Stderr = os.Stderr
		if p.Run() != nil {
			return errAuth
		}
	}
	if e = checkSubscription(ctx, work, env); e != nil {
		return e
	}
	if login {
		fmt.Println("已确认 Claude.ai 个人订阅身份，未发送模型请求")
		return nil
	}
	ch, e := begin(sock, config)
	if e != nil {
		return e
	}
	defer ch.Close()
	if ch.Rules != "" {
		if os.WriteFile(filepath.Join(work, "CLAUDE.md"), []byte(ch.Rules), 0600) != nil {
			return invalid
		}
	}
	args, e := ch.args(guestPath, sock)
	if e != nil {
		return e
	}
	p := exec.CommandContext(ctx, cliPath, args...)
	p.Env = guestEnv(d, config, ch.Project)
	p.Dir = work
	p.Stdin = os.Stdin
	p.Stdout = os.Stdout
	p.Stderr = os.Stderr
	return monitor(ch, config, p, 4*time.Second)
}

func monitor(ch *channel, config string, p *exec.Cmd, interval time.Duration) error {
	if err := p.Start(); err != nil {
		return errors.New("无法启动云端 CLI")
	}
	exit := make(chan error, 1)
	go func() { exit <- p.Wait() }()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case err := <-exit:
			if e := ch.update(config, true); e != nil {
				return errors.New("历史最终写回失败，保留已确认版本")
			}
			return err
		case <-tick.C:
			if e := ch.update(config, false); e != nil {
				_ = p.Process.Kill()
				<-exit
				return errors.New("Mac 通道或历史同步失败，已终止云端 CLI")
			}
		}
	}
}
