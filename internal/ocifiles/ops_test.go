package ocifiles

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testDevelopmentStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root, []string{"src/main.go"})
	if err != nil {
		t.Fatal(err)
	}
	s.EnableDevelopment(map[string]bool{"src/main.go": true})
	s.AllowParents()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s.SetRecovery(dir)
	return s, root
}

func TestWriteCreatesPrivateNestedDirectories(t *testing.T) {
	s, root := testDevelopmentStore(t)
	defer s.Close()
	hash, err := s.Write("src/new/one/two.go", "new", "package two\n")
	if err != nil || len(hash) != 64 {
		t.Fatalf("nested create = %q %v", hash, err)
	}
	if _, err := os.Stat(filepath.Join(root, "src", "new", "one", "two.go")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"src/new", "src/new/one"} {
		st, err := os.Stat(filepath.Join(root, dir))
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Fatalf("directory %s not private: %v %v", dir, st, err)
		}
	}
	if _, err := s.Write("config/new.go", "new", "package config\n"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ignored directory create = %v", err)
	}
}

func TestNestedCreateHonorsGitignoreAndScope(t *testing.T) {
	s, root := testDevelopmentStore(t)
	defer s.Close()
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("blocked/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write("blocked/deep/file.go", "new", "package blocked\n"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ignored nested create = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "blocked")); !os.IsNotExist(err) {
		t.Fatalf("ignored directory left behind: %v", err)
	}
	s.EnableScope(map[string]bool{"src/main.go": true}, "src")
	if _, err := s.Write("other/file.go", "new", "package other\n"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("out-of-scope nested create = %v", err)
	}
}

func TestMoveRejectsStaleAndOverwrites(t *testing.T) {
	s, _ := testDevelopmentStore(t)
	defer s.Close()
	_, hash, err := s.Read("src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Move(context.Background(), "src/main.go", "src/renamed.go", strings.Repeat("0", 64)); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale move = %v", err)
	}
	if _, err := s.Write("src/target.go", "new", "package target\n"); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(context.Background(), "src/main.go", "src/target.go", hash); !errors.Is(err, ErrDestination) {
		t.Fatalf("occupied move = %v", err)
	}
	if err := s.Move(context.Background(), "src/main.go", "src/renamed.go", hash); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Read("src/main.go"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old path remains granted: %v", err)
	}
	if _, _, err := s.Read("src/renamed.go"); err != nil {
		t.Fatalf("new path unreadable: %v", err)
	}
}

func TestRenameNoReplaceNeverOverwrites(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "from.go"), []byte("from"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "to.go"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	err = renameNoReplace(int(dir.Fd()), "from.go", int(dir.Fd()), "to.go")
	if err != unix.EEXIST {
		t.Fatalf("rename existing target = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(root, "to.go"))
	if err != nil || string(got) != "keep" {
		t.Fatalf("target changed after rejected rename: %q %v", got, err)
	}
}

func TestRecycleAndRestore(t *testing.T) {
	s, root := testDevelopmentStore(t)
	defer s.Close()
	_, hash, err := s.Read("src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Recycle(context.Background(), "src/main.go", hash)
	if err != nil || !validToken(token) {
		t.Fatalf("recycle = %q %v", token, err)
	}
	if _, err := os.Stat(filepath.Join(root, "src", "main.go")); !os.IsNotExist(err) {
		t.Fatalf("source still exists: %v", err)
	}
	if err := s.RestoreRecycled(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "src", "main.go")); err != nil || string(got) != "package main\n" {
		t.Fatalf("restored contents = %q %v", got, err)
	}
	if err := s.RestoreRecycled(context.Background(), token); !errors.Is(err, ErrRecycleMissing) {
		t.Fatalf("second restore = %v", err)
	}
}

func TestRecycleRejectsReplacedPrivateRoot(t *testing.T) {
	s, _ := testDevelopmentStore(t)
	defer s.Close()
	if err := os.Symlink("/tmp", filepath.Join(s.recovery, recycleDirName)); err != nil {
		t.Fatal(err)
	}
	_, hash, err := s.Read("src/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recycle(context.Background(), "src/main.go", hash); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("recycle through replaced private root = %v", err)
	}
}

func TestPrivateRecycleConflictAndScope(t *testing.T) {
	s, root := testDevelopmentStore(t)
	defer s.Close()
	s.EnableScope(map[string]bool{"src/main.go": true}, "src")
	if _, e := s.Write("other/new/x.go", "new", "x"); e == nil {
		t.Fatal("outside scope")
	}
	if _, e := os.Lstat(filepath.Join(root, "other")); !os.IsNotExist(e) {
		t.Fatal("leaked directory")
	}
	s.allowed["src/readonly.go"] = struct{}{}
	_, hash, _ := s.Read("src/main.go")
	if e := s.Move(context.Background(), "src/main.go", "src/readonly.go", hash); e == nil {
		t.Fatal("readonly destination")
	}
	// Simulate an atomic save just before the kernel moves the source.
	orig := filepath.Join(root, "src/main.go")
	s.syncParent = func(_ *os.File) error {
		s.syncParent = (*os.File).Sync
		tmp := orig + ".tmp"
		if e := os.WriteFile(tmp, []byte("edited"), 0600); e != nil {
			t.Fatal(e)
		}
		return os.Rename(tmp, orig)
	}
	if _, e := s.Recycle(context.Background(), "src/main.go", hash); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(orig); e != nil || string(b) != "edited" {
		t.Fatal("editor content lost")
	}
	if _, e := os.Stat(filepath.Join(root, recycleDirName)); !os.IsNotExist(e) {
		t.Fatal("recycle leaked into project")
	}
}
