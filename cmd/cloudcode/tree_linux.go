package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The guest is a single-session process. After exec.Cmd.Wait has reaped the
// direct child, Linux reparents its remaining descendants here, even if they
// started their own process group. Never signal a different session by UID.
func supervise() error {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return unsafeGuest
	}
	if _, err := os.ReadFile("/proc/thread-self/children"); err != nil {
		return unsafeGuest
	}
	return nil
}

func drainTree() error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pid, err := unix.Wait4(-1, nil, unix.WNOHANG, nil)
		if errors.Is(err, unix.ECHILD) {
			return nil
		}
		if pid > 0 || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return errProfile
		}
		lists, err := filepath.Glob("/proc/self/task/*/children")
		if err != nil || len(lists) == 0 {
			return errProfile
		}
		for _, list := range lists {
			b, e := os.ReadFile(list)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return errProfile
			}
			for _, id := range strings.Fields(string(b)) {
				p, e := strconv.Atoi(id)
				if e != nil || p < 2 {
					return errProfile
				}
				// No concurrent waiters here. An exited child remains a zombie until
				// our next Wait4, so its pid cannot be recycled between read and kill.
				if e = unix.Kill(p, unix.SIGKILL); e != nil && !errors.Is(e, unix.ESRCH) {
					return errProfile
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errProfile
}
