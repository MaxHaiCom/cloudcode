package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReleasePID(t *testing.T) {
	if dir := os.Getenv("OCIC_CANCEL_TEST_DIR"); dir != "" {
		// Replace the actual launcher process, but use synthetic approval data.
		e := execRelease(`import os,sys,time,pathlib
d=pathlib.Path(sys.argv[1])
(d/"ready").write_text(str(os.getpid()))
while not (d/"allow").exists():
    time.sleep(.01)
(d/"commit").touch()`, dir, "test", dir)
		t.Fatal(e)
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		dir := t.TempDir()
		p := exec.Command(os.Args[0], "-test.run=^TestReleasePID$")
		p.Env = append(os.Environ(), "OCIC_CANCEL_TEST_DIR="+dir)
		if e := p.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = p.Process.Kill() })
		var pid []byte
		for i := 0; i < 300; i++ {
			pid, _ = os.ReadFile(filepath.Join(dir, "ready"))
			if len(pid) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if string(pid) != fmt.Sprint(p.Process.Pid) {
			t.Fatal("updater did not replace entry PID", string(pid))
		}
		if p.Process.Signal(sig) != nil || p.Wait() == nil || p.ProcessState.Sys().(syscall.WaitStatus).Signal() != sig {
			t.Fatal("signal lost", sig)
		}
		if os.WriteFile(filepath.Join(dir, "allow"), nil, 0600) != nil {
			t.Fatal("fixture")
		}
		if _, e := os.Lstat(filepath.Join(dir, "commit")); !os.IsNotExist(e) {
			t.Fatal("unexpected commit")
		}
	}
}
