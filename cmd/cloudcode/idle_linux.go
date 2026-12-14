package main

import (
	"io/fs"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// An idle hint can only suppress a no-op scan. It never produces a delta
// or a final acknowledgement. Watch verified file descriptors, not paths.
// Re-enumerate names and compare metadata even if no events were delivered.
type idleLogs struct {
	fd      int
	files   map[string]syscall.Stat_t
	skips   int
	expires time.Time
}

func (w *idleLogs) reset() {
	if w.files != nil {
		unix.Close(w.fd)
	}
	*w = idleLogs{}
}

func (w *idleLogs) start(logs snapshot, finish bool) {
	// A periodic full comparison still needs a watch before the first byte
	// is read. Reuse the live queue only for a scheduled, clean sweep.
	if !finish && w.files != nil && (w.skips >= 5 || time.Now().After(w.expires)) && w.quiet() {
		clear(w.files)
		w.skips = 0
		w.expires = time.Now().Add(24 * time.Second)
		return
	}
	w.reset()
	if finish {
		return
	}
	size := 0
	for _, f := range logs {
		size += len(f.Data)
	}
	if size < 1<<20 {
		return
	}
	fd, e := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if e != nil {
		return
	}
	w.fd = fd
	w.files = make(map[string]syscall.Stat_t, len(logs))
	w.expires = time.Now().Add(24 * time.Second)
}

func (w *idleLogs) watch(name string, f *os.File, info os.FileInfo) {
	if w.files == nil {
		return
	}
	const mask = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_MOVE_SELF | unix.IN_DELETE_SELF
	if _, e := unix.InotifyAddWatch(w.fd, "/proc/self/fd/"+strconv.Itoa(int(f.Fd())), mask); e != nil {
		w.reset()
		return
	}
	w.files[name] = *info.Sys().(*syscall.Stat_t)
}

func (w *idleLogs) quiet() bool {
	var events [4096]byte
	// A queued event, overflow, removed watch or read error all force a full scan.
	_, e := unix.Read(w.fd, events[:])
	return e == unix.EAGAIN
}

func (w *idleLogs) unchanged(dir string) bool {
	if len(w.files) == 0 || w.skips >= 5 || time.Now().After(w.expires) || !w.quiet() {
		return false
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return false
	}
	defer root.Close()
	count := 0
	e = walkLogs(root, func(name string, d fs.DirEntry) error {
		prev, ok := w.files[name]
		if !ok || !d.Type().IsRegular() {
			return invalid
		}
		info, e := d.Info()
		if e != nil {
			return invalid
		}
		now := info.Sys().(*syscall.Stat_t)
		if now.Dev != prev.Dev || now.Ino != prev.Ino || now.Nlink != 1 || now.Mode != prev.Mode ||
			now.Size != prev.Size || now.Mtim != prev.Mtim || now.Ctim != prev.Ctim {
			return invalid
		}
		count++
		return nil
	})
	w.skips++
	return e == nil && count == len(w.files) && w.quiet()
}
