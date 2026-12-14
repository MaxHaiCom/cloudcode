package main

import (
	"context"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPickerInterrupt(t *testing.T) {
	if os.Getenv("OCIC_PICKER_PTY") == "fixture" {
		if e := run([]string{"--resume"}); e != nil {
			t.Fatal(e)
		}
		t.Fatal("unexpected return")
	}
	home, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(home, "project")
	if os.Mkdir(root, 0700) != nil || os.Mkdir(filepath.Join(home, ".ssh"), 0700) != nil || os.WriteFile(filepath.Join(home, ".ssh", "cloudcode-primary"), nil, 0600) != nil {
		t.Fatal("fixture")
	}
	id := digest([]byte(root))
	db, e := ocihistory.Open(filepath.Join(home, "Library", "Application Support", "ocic", historyScope, id), id)
	if e != nil {
		t.Fatal(e)
	}
	b, e := encode(snapshot{{fixtureID + ".jsonl", []byte(logData), 1}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := db.Save("", b); e != nil {
		t.Fatal(e)
	}
	db.Close()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, "/usr/bin/python3", "-IBS", "-c", `import os,pty,select,signal,sys,time
pid,fd=pty.fork()
if not pid:
    os.execv(sys.argv[1],[sys.argv[1],"-test.run=^TestPickerInterrupt$"])
try:
    buf=b""
    while b" > " not in buf and len(buf)<2000:
        assert select.select([fd],[],[],4)[0], "missing local picker"
        buf+=os.read(fd,2048)
    assert b" > " in buf and sys.argv[2].encode() in buf
    os.write(fd,b"\x03")
    end=time.monotonic()+3
    while time.monotonic()<end:
        child,status=os.waitpid(pid,os.WNOHANG)
        if child:
            pid=None
            assert os.waitstatus_to_exitcode(status)==-signal.SIGINT
            break
        time.sleep(.02)
    assert not pid, "Ctrl-C did not stop picker"
finally:
    if pid:
        os.kill(pid,signal.SIGKILL)
        os.waitpid(pid,0)
    os.close(fd)
`, exe, fixtureID[:9])
	p.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "OCIC_PICKER_PTY=fixture"}
	p.Dir = root
	if b, e := p.CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
}
