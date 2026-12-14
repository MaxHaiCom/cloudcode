package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

//go:embed Surface.swift
var swiftSurface []byte

const appPath = "/opt/ocic-direct-018/control.py"
const appPin = "REBUILD_PIN_001"

var appError = errors.New("主节点窗口未正常显示或连接已中断。请核对 browser status 和 lease-check")

// The local renderer and the authenticated SSH session communicate exclusively
// over pipes. Control receipts stay local. Never log input events or clipboard data.
type events struct {
	dest                        io.Writer
	tail                        []byte
	check, painted, proof, done bool
}

func (s *events) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		line, rest, more := bytes.Cut(p, []byte{'\n'})
		if len(s.tail)+len(line) > 409999 || s.done {
			return 0, appError
		}
		s.tail = append(s.tail, line...)
		if !more {
			break
		}
		row := s.tail
		s.tail = nil
		if bytes.Equal(row, []byte(`["verified"]`)) || bytes.Equal(row, []byte(`["closed"]`)) {
			if !s.painted || s.check != bytes.Equal(row, []byte(`["verified"]`)) || (s.check && !s.proof) {
				return 0, appError
			}
			s.done = true
		} else {
			if bytes.Equal(row, []byte(`["ack"]`)) {
				s.painted = true
			}
			if bytes.Equal(row, []byte(`["proof"]`)) {
				if !s.check || !s.painted {
					return 0, appError
				}
				s.proof = true
			}
			if len(row) < 3 || row[0] != '[' || row[len(row)-1] != ']' || bytes.IndexByte(row, '\r') >= 0 {
				return 0, appError
			}
			if _, e := s.dest.Write(append(row, '\n')); e != nil {
				return 0, appError
			}
		}
		p = rest
	}
	return n, nil
}

func surfaceCommand(ctx context.Context, home, dir string, check bool) *exec.Cmd {
	args := []string{filepath.Join(dir, "Surface.swift")}
	if check {
		args = append(args, "--check")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/swift", args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "TMPDIR=" + dir + "/"}
	return cmd
}

func appView(parent context.Context, home string, stream io.ReadWriteCloser, check bool, abortSSH context.CancelFunc) error {
	life, cancel := context.WithCancel(parent)
	defer cancel()
	if check {
		var end context.CancelFunc
		life, end = context.WithTimeout(life, 40*time.Second)
		defer end()
	}
	dir, err := os.MkdirTemp("/private/tmp", "ocic-direct-")
	if err != nil {
		return appError
	}
	owner, err := os.Lstat(dir)
	if err != nil || !owner.IsDir() || owner.Mode().Perm() != 0700 {
		return appError
	}
	defer func() {
		if now, e := os.Lstat(dir); e == nil && os.SameFile(owner, now) {
			_ = os.RemoveAll(dir)
		}
	}()
	if os.WriteFile(filepath.Join(dir, "Surface.swift"), swiftSurface, 0600) != nil {
		return appError
	}
	p := surfaceCommand(life, home, dir, check)
	output := &events{dest: stream, check: check}
	p.Stdout = output
	in, err := p.StdinPipe()
	if err != nil {
		return appError
	}
	if p.Start() != nil {
		in.Close()
		return appError
	}
	if !check {
		fmt.Fprintln(os.Stderr, "主节点 Chromium · ⌘C / ⌘V 传纯文本 · 按住 ⌥ 拖动窗口 · ⌘0 切换大小 · ⌘⇧0 找回主窗口 · ⌘W 关闭并回收。最长 60 分钟。")
	}
	drained := make(chan struct{})
	go func() {
		_, _ = io.Copy(in, stream)
		_ = in.Close()
		close(drained)
	}()
	waitErr := p.Wait()
	stream.Close()
	timer := time.NewTimer(9 * time.Second)
	defer timer.Stop()
	select {
	case <-drained:
	case <-timer.C:
		abortSSH()
		<-drained
		return appError
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	if waitErr != nil || !output.done || len(output.tail) > 0 {
		return appError
	}
	if check {
		fmt.Println("主节点 Chromium · 11 项网页权限拒绝、原生窗口与 WebP 画面、双站出口与代理中断、中英文样例往返通过。未使用本机浏览器、登录页或系统剪贴板。")
	}
	return nil
}
