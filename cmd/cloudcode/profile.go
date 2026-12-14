package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const marker = ".cloudcode-running-v1"

var errProfile = errors.New("专用登录目录忙、存在上次异常退出残留或权限不安全，已拒绝启动")
var errAuth = errors.New("云端 CLI 未确认本人 Claude.ai Pro/Max/Ultra 订阅，已停止。请在 Mac 用当前节点的 account 核对账号，再由本人登录")

// Profile lives entirely on the guest tmpfs. Only the official CLI manages
// credentials. The bridge never reads or transports credential files.
type profile struct {
	dir  string
	lock *os.File
}

func openProfile(dir string) (*profile, error) {
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return nil, errProfile
	}
	lock, e := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if e != nil {
		return nil, errProfile
	}
	st, e := lock.Stat()
	if e != nil || st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return nil, errProfile
	}
	p := &profile{dir, lock}
	fd := int(lock.Fd())
	var state unix.Stat_t
	status := unix.Fstatat(fd, marker, &state, unix.AT_SYMLINK_NOFOLLOW)
	recovering := status == nil
	if recovering && (state.Mode&unix.S_IFMT != unix.S_IFREG || state.Mode&0777 != 0600 || int(state.Uid) != os.Geteuid() || state.Nlink != 1 || state.Size != 0) || !recovering && status != unix.ENOENT {
		lock.Close()
		return nil, errProfile
	}
	if p.inspect(recovering) != nil {
		lock.Close()
		return nil, errProfile
	}
	if !recovering {
		m, err := unix.Openat(fd, marker, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			lock.Close()
			return nil, errProfile
		}
		unix.Close(m)
	} else {
		fmt.Fprintln(os.Stderr, "cloudcode 检测到上次中断，已清除专用临时区的未确认数据。历史以 Mac 上次确认的版本为准。")
	}
	return p, nil
}
func (p *profile) inspect(clean bool) error {
	actual, e := os.Lstat(p.dir)
	lock, e2 := p.lock.Stat()
	if e != nil || e2 != nil || !os.SameFile(actual, lock) {
		return errProfile
	}
	anchor := p.dir
	if runtime.GOOS == "linux" {
		// Pin cleanup to the directory we actually locked, even if another
		// same-UID process renames the profile during cleanup.
		anchor = "/proc/self/fd/" + strconv.Itoa(int(p.lock.Fd()))
		target, e := os.Stat(anchor)
		if e != nil || !os.SameFile(target, lock) {
			return errProfile
		}
	}
	list, e := os.ReadDir(anchor)
	if e != nil {
		return errProfile
	}
	for _, item := range list {
		switch item.Name() {
		case marker, ".credentials.json", ".claude.json":
			st, e := item.Info()
			if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
				return errProfile
			}
		default:
			// openProfile verified there were no unrelated entries when we started.
			if !clean || os.RemoveAll(filepath.Join(anchor, item.Name())) != nil {
				return errProfile
			}
		}
	}
	return nil
}
func (p *profile) close() error {
	defer p.lock.Close()
	if p.inspect(true) != nil || unix.Unlinkat(int(p.lock.Fd()), marker, 0) != nil {
		return errProfile
	}
	return nil
}

// No API-key fallback. Unknown status formats also fail closed.
func subscription(b []byte) bool {
	var s struct {
		LoggedIn                                                bool
		AuthMethod, APIProvider, SubscriptionType, APIKeySource string
	}
	if json.Unmarshal(b, &s) != nil {
		return false
	}
	plan := strings.ToLower(s.SubscriptionType)
	return s.LoggedIn && s.AuthMethod == "claude.ai" && s.APIProvider == "firstParty" && s.APIKeySource == "" && (plan == "pro" || plan == "max" || plan == "ultra")
}
func checkSubscription(ctx context.Context, dir string, env []string) error {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p := captureCommand(c, cliPath, "auth", "status", "--json")
	p.Dir = dir
	p.Env = env
	b, e := p.Output()
	if e != nil || !subscription(b) {
		return errAuth
	}
	return nil
}

// Bound waits for inherited output descriptors after the direct child exits.
func captureCommand(ctx context.Context, file string, args ...string) *exec.Cmd {
	p := exec.CommandContext(ctx, file, args...)
	p.WaitDelay = 1500 * time.Millisecond
	return p
}
