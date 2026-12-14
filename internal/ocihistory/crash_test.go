package ocihistory

import (
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ociexchange"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Exercise the installed OS primitive in a separate process. No caller cleanup
// can run between successful publication and the process exit.
func TestPublishCrash(t *testing.T) {
	if mode := os.Getenv("CLOUDCODE_CRASH_FIXTURE"); mode != "" {
		if mode != ".key" && mode != ".state" {
			t.Fatal("mode")
		}
		s, e := Open(filepath.Join(os.Getenv("CLOUDCODE_CRASH_DIR"), "db"), testProject)
		if e != nil {
			t.Fatal(e)
		}
		if mode == ".state" {
			if _, e = s.Save("", []byte("first")); e != nil {
				t.Fatal(e)
			}
		}
		// Re-stage the actual private fixture and crash in the publication
		// window without directory sync, deferred cleanup, or Store.Close.
		if os.Rename(filepath.Join(s.dir, mode), filepath.Join(s.dir, "staged")) != nil {
			t.Fatal("stage")
		}
		if e := ociexchange.Publish(int(s.anchor.Fd()), "staged", mode); e != nil {
			t.Fatal(e)
		}
		os.Exit(27)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "db")
	for _, entry := range []string{".key", ".state"} {
		p := exec.Command(os.Args[0], "-test.run=^TestPublishCrash$")
		p.Env = append(os.Environ(), "CLOUDCODE_CRASH_FIXTURE="+entry, "CLOUDCODE_CRASH_DIR="+root)
		var exit *exec.ExitError
		if !errors.As(p.Run(), &exit) || exit.ExitCode() != 27 {
			t.Fatal("expected abrupt exit")
		}
		info, e := os.Lstat(filepath.Join(dir, entry))
		if e != nil || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			t.Fatal("publication", e)
		}
		s, e := Open(dir, testProject)
		if e != nil {
			t.Fatal(e)
		}
		b, _, e := s.Load()
		if e != nil || entry == ".state" && string(b) != "first" {
			t.Fatal("reopen", e)
		}
		if os.WriteFile(filepath.Join(dir, "candidate"), []byte("never replace"), 0600) != nil {
			t.Fatal("fixture")
		}
		if ociexchange.Publish(int(s.anchor.Fd()), "candidate", entry) == nil {
			t.Fatal("overwrote existing entry")
		}
		if now, e := os.Lstat(filepath.Join(dir, entry)); e != nil || !os.SameFile(info, now) {
			t.Fatal("lost original")
		}
		s.Close()
	}
}
