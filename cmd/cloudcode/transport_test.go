package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerScopeAndSSH(t *testing.T) {
	home := t.TempDir()
	target := func(v string) string {
		t.Setenv("CLOUDCODE_HOST", v)
		_, base, e := currentProject(home)
		if e != nil {
			t.Fatal(e)
		}
		return base
	}
	a := target("one.example.invalid")
	if a != target("ONE.example.invalid") || a == target("two.example.invalid") || a == target("") {
		t.Fatal("wrong history namespace")
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "169.254.169.254", "-oProxyCommand=cat", "e.invalid:22", "u@example.invalid", "s.invalid\n", "foo;id.invalid", "a..com", "::1", "0.0.0.0", "123.45.67.890"} {
		t.Setenv("CLOUDCODE_HOST", bad)
		if _, e := serverName(home); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	t.Setenv("CLOUDCODE_HOST", "one.example.invalid")
	key := filepath.Join(home, ".ssh", "cloudcode")
	if e := os.Mkdir(filepath.Dir(key), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(key, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := preflight(home); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := preflight(home); e == nil {
		t.Fatal("publicly readable identity")
	}
	args := sshArgs("one.example.invalid", key, "/tmp/remote", "/tmp/local")
	if _, e := exec.LookPath("/usr/bin/ssh"); e != nil {
		t.Fatal(e)
	}
	for _, part := range []string{"EscapeChar=none", "IdentityAgent=none", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ExitOnForwardFailure=yes", "-F /dev/null", "-R /tmp/remote:/tmp/local"} {
		if !strings.Contains(strings.Join(args, " "), part) {
			t.Fatal(part)
		}
	}
}
