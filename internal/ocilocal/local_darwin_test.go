package ocilocal

import (
	"context"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, root, n, b string) *ocifiles.Store {
	t.Helper()
	if os.WriteFile(filepath.Join(root, n), []byte(b), 0600) != nil {
		t.Fatal("write")
	}
	f, e := ocifiles.Open(root, []string{n})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
func TestPythonSeatbelt(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	ctx := context.Background()
	f := filepath.Join(root, "offlimits")
	if os.WriteFile(f, []byte("out"), 0600) != nil {
		t.Fatal()
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	b := fmt.Sprintf(`import unittest,os,socket,subprocess
class TestIsolation(unittest.TestCase):
 def test_private(self):
  with self.assertRaises(PermissionError):open(%q)
  with self.assertRaises(PermissionError):os.stat(%q)
  with self.assertRaises(PermissionError):open(%q,"w")
  with self.assertRaises(PermissionError):open(__file__,"w")
  with self.assertRaises(PermissionError):socket.create_connection(("127.0.0.1",%d),timeout=1)
  with self.assertRaises(PermissionError):subprocess.run(["/bin/true"])
  self.assertNotIn("CLOUDCODE_ENV_TEST",os.environ)
`, f, f, f, l.Addr().(*net.TCPAddr).Port)
	t.Setenv("CLOUDCODE_ENV_TEST", "never-export")
	s := fixture(t, root, "test_local.py", b)
	p := Plan{Language: "python"}
	result, e := p.Run(ctx, root, s, "mac_test")
	if e != nil || !result.(Results).Passed || result.(Results).Tests != 1 {
		t.Fatalf("sandbox %v %v", result, e)
	}
	if data, e := os.ReadFile(f); e != nil || string(data) != "out" {
		t.Fatal("outside changed")
	}
	for _, suffix := range []string{b + "  self.fail()\n", "pass\n"} {
		if os.WriteFile(filepath.Join(root, "test_local.py"), []byte(suffix), 0600) != nil {
			t.Fatal()
		}
		r, e := p.Run(ctx, root, s, "mac_test")
		if e != nil || r.(Results).Passed {
			t.Fatal(r, e)
		}
		if suffix != "pass\n" && (len(r.(Results).Locations) == 0 || r.(Results).Locations[0].Path != "test_local.py") {
			t.Fatal("no safe failure location", r)
		}
	}
	ctx, stop := context.WithCancel(ctx)
	stop()
	if _, e = p.Run(ctx, root, s, "mac_test"); e == nil {
		t.Fatal("expired")
	}
}
func TestGoSeatbelt(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	s := fixture(t, root, "local_test.go", `package sample
import("testing";"os";"net")
func TestOne(t *testing.T){
 if _,e:=os.ReadFile("/etc/hosts");e==nil{t.Fatal("read")}
 if e:=os.WriteFile("note",nil,0600);e==nil{t.Fatal("write")}
 if s,e:=net.Listen("tcp4","127.0.0.1:0");e==nil{s.Close();t.Fatal("listen")}
}
`)
	r, e := (Plan{Language: "go"}).Run(context.Background(), root, s, "mac_test")
	if e != nil || !r.(Results).Passed || r.(Results).Tests != 1 {
		t.Fatal(r, e)
	}
}

func TestPythonDiscoversNestedTestsAndFailsClosed(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if os.Mkdir(filepath.Join(root, "nested"), 0700) != nil {
		t.Fatal("mkdir")
	}
	files := map[string]string{
		"test_root.py":         "import unittest\nclass Root(unittest.TestCase):\n def test_ok(self): pass\n",
		"nested/test_inner.py": "import unittest\nclass Inner(unittest.TestCase):\n def test_bad(self): self.assertEqual(1, 2)\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := ocifiles.Open(root, []string{"test_root.py", "nested/test_inner.py"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	result, err := (Plan{Language: "python"}).Run(context.Background(), root, store, "mac_test")
	if err != nil {
		t.Fatal(err)
	}
	r := result.(Results)
	if r.Tests != 2 || r.Passed || len(r.Locations) == 0 || r.Locations[0].Path != "nested/test_inner.py" {
		t.Fatalf("nested test was not accounted for: %+v", r)
	}
}

func TestPythonWithoutTestsFailsClosed(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	store := fixture(t, root, "implementation.py", "def helper(): return 1\n")
	result, err := (Plan{Language: "python"}).Run(context.Background(), root, store, "mac_test")
	if err != nil {
		t.Fatal(err)
	}
	if r := result.(Results); r.Tests != 0 || r.Passed {
		t.Fatalf("source without tests reported success: %+v", r)
	}
}

func TestGitScope(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	f := fixture(t, root, "selected.go", "package a\n")
	gitcmd := func(args ...string) {
		t.Helper()
		c := exec.Command(xcode+"/usr/bin/git", args...)
		c.Dir = root
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if c.Run() != nil {
			t.Fatal(args[0])
		}
	}
	gitcmd("init", "-q")
	gitcmd("add", "selected.go")
	gitcmd("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
	gitcmd("config", "core.fsmonitor", "touch "+root+"/triggered")
	gitcmd("config", "filter.check.clean", "touch "+root+"/triggered")
	fixture(t, root, "outside.go", "package b\n")
	if os.WriteFile(filepath.Join(root, ".gitattributes"), []byte("*.go filter=check\n"), 0600) != nil {
		t.Fatal("attributes")
	}
	p := Plan{Git: true}
	for _, expected := range []string{"same", "modified"} {
		res, e := p.Run(context.Background(), root, f, "mac_git_status")
		if e != nil || len(res.(map[string]any)["files"].([]FileState)) != 1 || res.(map[string]any)["files"].([]FileState)[0] != (FileState{"selected.go", "same", expected}) {
			t.Fatal(res, e)
		}
		if os.WriteFile(filepath.Join(root, "selected.go"), []byte("package b\n"), 0600) != nil {
			t.Fatal("write")
		}
		if _, e = os.Stat(filepath.Join(root, "triggered")); !os.IsNotExist(e) {
			t.Fatal("external git action")
		}
	}
}

func TestGitWorktreeScope(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	if os.WriteFile(filepath.Join(root, "selected.go"), []byte("package a\n"), 0600) != nil {
		t.Fatal("write")
	}
	gitcmd := func(args ...string) {
		t.Helper()
		c := exec.Command(xcode+"/usr/bin/git", args...)
		c.Dir = root
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if c.Run() != nil {
			t.Fatal(args[0])
		}
	}
	gitcmd("init", "-q")
	gitcmd("add", "selected.go")
	gitcmd("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
	base, _ := filepath.EvalSymlinks(t.TempDir())
	wt := filepath.Join(base, "sibling")
	gitcmd("worktree", "add", "--detach", wt, "HEAD")
	store, err := ocifiles.Open(wt, []string{"selected.go"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	result, err := (Plan{Git: true}).Run(context.Background(), wt, store, "mac_git_status")
	if err != nil {
		t.Fatal(err)
	}
	states := result.(map[string]any)["files"].([]FileState)
	if len(states) != 1 || states[0] != (FileState{"selected.go", "same", "same"}) {
		t.Fatalf("worktree git state: %+v", states)
	}
}

func TestFixedNamesCannotShrink(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	fixture(t, root, "test_a.py", "import unittest\nclass Test(unittest.TestCase):\n def test_ok(self):pass\n")
	fixture(t, root, "test_b.py", "raise RuntimeError()\n")
	f, e := ocifiles.Open(root, []string{"test_a.py", "test_b.py"})
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if os.Remove(filepath.Join(root, "test_b.py")) != nil || len(f.List()) != 1 || len(f.Granted()) != 2 {
		t.Fatal("fixture")
	}
	p := Plan{Language: "python", Git: true}
	for _, action := range []string{"mac_test", "mac_git_status"} {
		if _, e = p.Run(context.Background(), root, f, action); e == nil {
			t.Fatal("missing file ignored", action)
		}
	}
}
