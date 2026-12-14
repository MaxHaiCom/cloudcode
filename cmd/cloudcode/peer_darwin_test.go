package main

import (
	"context"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDisconnectStopsMacTest(t *testing.T) {
	root, e := os.MkdirTemp("/tmp", "cloudcode-disconnect-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	root, _ = filepath.EvalSymlinks(root)
	s := filepath.Join(root, "s")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: s, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	client, e := net.Dial("unix", s)
	if e != nil {
		t.Fatal(e)
	}
	server, e := l.AcceptUnix()
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	live, stop := peerLifetime(context.Background(), server)
	defer stop()
	if e = os.WriteFile(filepath.Join(root, "test_long.py"), []byte("import time\ntime.sleep(9)\n"), 0600); e != nil {
		t.Fatal(e)
	}
	files, e := ocifiles.Open(root, []string{"test_long.py"})
	if e != nil {
		t.Fatal(e)
	}
	defer files.Close()
	done := make(chan error, 1)
	go func() { _, e := (ocilocal.Plan{Language: "python"}).Run(live, root, files, "mac_test"); done <- e }()
	select {
	case <-done:
		t.Fatal("action ended before peer disconnect")
	case <-time.After(450 * time.Millisecond):
	}
	client.Close()
	select {
	case e := <-done:
		if e == nil || live.Err() == nil {
			t.Fatal("not cancelled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("execution survived peer")
	}
}
