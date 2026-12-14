package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDetachedGuestChild(t *testing.T) {
	if os.Getenv("CLOUDCODE_TREE_TEST") != "1" {
		p := exec.Command(os.Args[0], "-test.run=^TestDetachedGuestChild$")
		p.Env = append(os.Environ(), "CLOUDCODE_TREE_TEST=1")
		if b, e := p.CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
		return
	}
	if e := supervise(); e != nil {
		t.Fatal(e)
	}
	d := t.TempDir()
	p := exec.Command("/bin/sh", "-c", "setsid /bin/sleep 45 </dev/null >/dev/null 2>&1 & echo $! > child; exec /bin/sleep 45")
	p.Dir = d
	if e := p.Start(); e != nil {
		t.Fatal(e)
	}
	var id int
	for i := 0; i < 200; i++ {
		b, _ := os.ReadFile(d + "/child")
		id, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		if id > 1 {
			if pg, e := syscall.Getpgid(id); e == nil && pg == id {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = p.Process.Kill()
	_ = p.Wait()
	if id < 2 || syscall.Kill(id, 0) != nil {
		t.Fatal("fixture was not running")
	}
	if e := drainTree(); e != nil {
		t.Fatal(e)
	}
	if syscall.Kill(id, 0) != syscall.ESRCH {
		t.Fatal("orphan")
	}
	start := time.Now()
	capture := captureCommand(context.Background(), "/bin/sh", "-c", "setsid /bin/sleep 30 & exit 0")
	if _, e := capture.CombinedOutput(); !errors.Is(e, exec.ErrWaitDelay) || time.Since(start) > 5*time.Second {
		t.Fatalf("inherited pipe %v %s", e, time.Since(start))
	}
	if e := drainTree(); e != nil {
		t.Fatal(e)
	}
	if e := exec.Command("/bin/true").Run(); e != nil {
		t.Fatal(e)
	}
}
