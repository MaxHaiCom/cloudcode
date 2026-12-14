package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const cliPath = "/usr/local/bin/claude"

var unsafeGuest = errors.New("远端需要专用非 root 账户与私有内存目录")

func guestEnv(home, config, id string) []string {
	return []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "TERM=xterm-256color", "LANG=C.UTF-8",
		"CLAUDE_CONFIG_DIR=" + config, "CLAUDE_CODE_PROJECT_DIR_NAME=" + id, "DISABLE_AUTOUPDATER=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"}
}
func guest(sock string, login bool) (result error) {
	if err := checkGuest(sock); err != nil {
		return err
	}
	defer os.Remove(sock)
	d, err := os.MkdirTemp(runDir, "s-")
	if err != nil {
		return unsafeGuest
	}
	defer os.RemoveAll(d)
	work, config := filepath.Join(d, "work"), filepath.Join(runDir, "profile")
	if os.Mkdir(work, 0700) != nil {
		return unsafeGuest
	}
	if err := supervise(); err != nil {
		return err
	}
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
		if drainTree() != nil || profile.close() != nil {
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
