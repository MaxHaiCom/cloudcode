package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIdleWatch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, fixtureID+".jsonl")
	b := []byte(strings.Repeat("{\"x\":1}\n", 1<<17))
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("fixture")
	}
	raw, e := capture(dir)
	if e != nil {
		t.Fatal(e)
	}
	logs, e := decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	var w idleLogs
	defer w.reset()
	var scratch []byte
	arm := func() {
		t.Helper()
		w.start(logs, false)
		if _, partial, e := scanLogs(dir, logs, &scratch, &w); partial || e != nil || len(w.files) != 1 {
			t.Fatal("arming", e)
		}
	}
	arm()
	for i := 0; i < 5; i++ {
		if !w.unchanged(dir) {
			t.Fatal("idle hint missing", i)
		}
	}
	if w.unchanged(dir) {
		t.Fatal("no periodic recheck")
	}
	arm()
	w.expires = time.Now().Add(-time.Second)
	if w.unchanged(dir) {
		t.Fatal("expired hint")
	}
	arm()
	second := filepath.Join(dir, "11111111-2222-3333-4444-555555555555.jsonl")
	if os.WriteFile(second, []byte("{}\n"), 0600) != nil || w.unchanged(dir) {
		t.Fatal("new log ignored")
	}
	if os.Remove(second) != nil {
		t.Fatal("cleanup")
	}
	arm()
	st, _ := os.Stat(p)
	if os.WriteFile(p, b, 0600) != nil || os.Chtimes(p, st.ModTime(), st.ModTime()) != nil || w.unchanged(dir) {
		t.Fatal("lost notification")
	}
	arm()
	fd := w.fd
	w.start(logs, true)
	if w.unchanged(dir) || len(w.files) != 0 {
		t.Fatal("skipped final check")
	}
	if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != unix.EBADF {
		t.Fatal("watch still open")
	}
	for i := 0; i < 12; i++ {
		arm()
		fd := w.fd
		w.reset()
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != unix.EBADF {
			t.Fatal("leaked fd", i)
		}
	}
	arm()
	if os.Rename(p, second) != nil || os.WriteFile(p, b, 0600) != nil || os.Remove(second) != nil || w.unchanged(dir) {
		t.Fatal("inode replacement")
	}
	arm()
	if os.Remove(p) != nil || w.unchanged(dir) {
		t.Fatal("deletion")
	}
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("restore")
	}
	arm()
	f, e := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteString("{}\n"); e != nil || f.Close() != nil || w.unchanged(dir) {
		t.Fatal("append")
	}
	if records, partial, e := scanLogs(dir, logs, &scratch, nil); e != nil || partial || len(records) != 1 || len(records[0].Data) != len(b)+3 {
		t.Fatal("append not captured")
	}
	if os.WriteFile(p, b, 0600) != nil {
		t.Fatal("restore")
	}
	arm()
	// Simulate a failed notification read without closing a live descriptor
	// that another goroutine could then reuse.
	fd = w.fd
	w.fd = -1
	if w.unchanged(dir) {
		t.Fatal("silently ignored queue error")
	}
	w.fd = fd
	w.reset()
	arm()
	b[5] = '2'
	if os.WriteFile(p, b, 0600) != nil || os.Chtimes(p, st.ModTime(), st.ModTime()) != nil || w.unchanged(dir) {
		t.Fatal("rewrite ignored")
	}
	if _, _, e := scanLogs(dir, logs, &scratch, nil); e == nil {
		t.Fatal("failed to detect changed bytes")
	}
}
