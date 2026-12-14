package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ociview"
)

//go:embed viewer.swift
var viewerSource []byte

const firefoxPin = "REBUILD_PIN_014"
const firefoxPath = "/opt/ocic-firefox-014/control.py"

var windowFailed = errors.New("独立窗口没有完成连接，已停止。请核对本机 Swift、主节点桌面及出口状态")

// Only these exact route names may select the separate desktop, and only
// the remote check action may supply frames to the local pixel self-test.
func windowMode(mode string) (native, firefox, test bool) {
	switch mode {
	case "window":
		return true, false, false
	case "window-check":
		return true, false, true
	case "firefox":
		return true, true, false
	case "firefox-check":
		return true, true, true
	}
	return false, false, false
}

func windowCompleted(test bool, err error, stdout string) bool {
	want := "WINDOW_CLOSED"
	if test {
		want = "WINDOW_OK"
	}
	return err == nil && strings.TrimSpace(stdout) == want
}

func nativeWindow(parent context.Context, rfb io.ReadWriteCloser, assets fs.FS, test bool) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	dir, err := os.MkdirTemp("", "ocic-display-")
	if err != nil {
		return windowFailed
	}
	owned, e := os.Lstat(dir)
	if e != nil || !owned.IsDir() || owned.Mode().Perm() != 0700 {
		return windowFailed
	}
	defer func() {
		if now, e := os.Lstat(dir); e == nil && os.SameFile(owned, now) {
			_ = os.RemoveAll(dir)
		}
	}()
	script := filepath.Join(dir, "viewer.swift")
	if os.WriteFile(script, viewerSource, 0600) != nil {
		return windowFailed
	}
	done := make(chan error, 1)
	launch := func(link string) error {
		args := []string{script}
		if test {
			args = append(args, "--check")
		}
		p := exec.CommandContext(ctx, "/usr/bin/swift", args...)
		p.Dir = dir
		p.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME"), "TMPDIR=" + dir, "LANG=en_US.UTF-8"}
		// Do not put the viewer URL into history, defaults, argv or the clipboard.
		in, e := p.StdinPipe()
		if e != nil {
			return windowFailed
		}
		var result bytes.Buffer
		p.Stdout = &result
		p.WaitDelay = 2 * time.Second
		if p.Start() != nil {
			in.Close()
			return windowFailed
		}
		if _, e = io.WriteString(in, link+"\n"); e != nil {
			in.Close()
			cancel()
			_ = p.Wait()
			return windowFailed
		}
		go func() {
			e := p.Wait()
			in.Close()
			if !windowCompleted(test, e, result.String()) {
				done <- windowFailed
				cancel()
				return
			}
			done <- nil
			cancel()
		}()
		return nil
	}
	// A clean close can reset the websocket before p.Wait observes the exit.
	// Only an explicit successful viewer receipt can make that a clean result.
	_ = ociview.Show(ctx, rfb, assets, launch)
	if parent.Err() != nil {
		cancel()
		select {
		case <-done:
		case <-time.After(2500 * time.Millisecond):
		}
		return parent.Err()
	}
	select {
	case e := <-done:
		return e
	case <-time.After(3 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(2500 * time.Millisecond):
		}
		return windowFailed
	}
}
