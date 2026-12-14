package ocifiles

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestReadWriteAndAllowlist(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.swift"), []byte("print(1)\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "notes"), 0o750); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root, []string{"main.swift", "notes/中文 文件.md", ".env"})
	if err == nil || !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("sensitive allowlist accepted: %v", err)
	}
	s, err = Open(root, []string{"main.swift", "notes/中文 文件.md"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.List(); len(got) != 1 || got[0] != "main.swift" {
		t.Fatalf("list = %#v", got)
	}
	content, hash, err := s.Read("main.swift")
	if err != nil || content != "print(1)\n" || len(hash) != 64 {
		t.Fatalf("read = %q %q %v", content, hash, err)
	}
	newHash, err := s.Write("notes/中文 文件.md", "new", "你好\n")
	if err != nil || len(newHash) != 64 {
		t.Fatalf("new write = %q %v", newHash, err)
	}
	if got := s.List(); len(got) != 2 {
		t.Fatalf("list after create = %#v", got)
	}
	if _, err := s.Write("main.swift", strings.Repeat("0", 64), "bad"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale write = %v", err)
	}
	if _, _, err := s.Read("../main.swift"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("path escape = %v", err)
	}
	if _, err := s.Write("other.md", "new", "bad"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unallowlisted write = %v", err)
	}
}

func TestRejectSymlinkHardlinkBinaryAndSize(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.txt", filepath.Join(root, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "real.txt"), filepath.Join(root, "hard.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin.txt"), []byte{0, 1, 2}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "large.txt"), []byte(strings.Repeat("x", maxFileSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root, []string{"link.txt", "hard.txt", "bin.txt", "large.txt"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.List(); len(got) != 0 {
		t.Fatalf("invalid files listed: %#v", got)
	}
	for _, name := range []string{"link.txt", "hard.txt", "bin.txt", "large.txt"} {
		if _, _, err := s.Read(name); !errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s read = %v", name, err)
		}
	}
}

func TestConcurrentCompareWrites(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f.md"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root, []string{"f.md"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, expected, err := s.Read("f.md")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, value := range []string{"one", "two"} {
		wg.Add(1)
		go func(value string) { defer wg.Done(); _, e := s.Write("f.md", expected, value); results <- e }(value)
	}
	wg.Wait()
	close(results)
	var success, conflict int
	for err := range results {
		if err == nil {
			success++
		}
		if errors.Is(err, ErrConflict) {
			conflict++
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflict=%d", success, conflict)
	}
}

func TestCloseAndRootReplacement(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root, []string{"f"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Read("f"); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed read = %v", err)
	}
	if _, err := s.Write("f", "new", "x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed write = %v", err)
	}
}

func TestPinnedParentRejection(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	dir := filepath.Join(root, "src")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("create")
	}
	if os.WriteFile(filepath.Join(other, "distance.go"), []byte("keep"), 0600) != nil {
		t.Fatal("fixture")
	}
	s, e := Open(root, []string{"src/distance.go", "src/missing.md", "src/pipe"})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Read("src/pipe"); !errors.Is(e, ErrInvalidFile) {
		t.Fatal("pipe was followed")
	}
	if e = os.Rename(dir, dir+"-old"); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(other, dir); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Read("src/distance.go"); e == nil {
		t.Fatal("symlink read")
	}
	if _, e = s.Write("src/missing.md", "new", "unsafe"); e == nil {
		t.Fatal("symlink write")
	}
	if _, e = os.Lstat(filepath.Join(other, "missing.md")); !os.IsNotExist(e) {
		t.Fatal("escaped directory")
	}
}
func TestExclusiveCreateAcrossStores(t *testing.T) {
	d := t.TempDir()
	a, e := Open(d, []string{"f"})
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := Open(d, []string{"f"})
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	out := make(chan error, 2)
	for _, s := range []*Store{a, b} {
		go func() { _, err := s.Write("f", "new", "first"); out <- err }()
	}
	left, right := <-out, <-out
	if (left == nil) == (right == nil) || (!errors.Is(left, ErrConflict) && !errors.Is(right, ErrConflict)) {
		t.Fatal(left, right)
	}
	if _, e = a.Write("f", "new", "overwrite"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if list, e := os.ReadDir(d); e != nil || len(list) != 1 || list[0].Name() != "f" {
		t.Fatal("unexpected file in project")
	}
}

func TestEditorSaveBetweenCheckAndExchange(t *testing.T) {
	d := t.TempDir()
	f, e := os.Open(d)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	fd := int(f.Fd())
	for name, body := range map[string]string{"f": "original", "pending": "assistant", "editor": "external edit"} {
		if os.WriteFile(filepath.Join(d, name), []byte(body), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	_, hash, old, e := readAt(fd, "f")
	if e != nil {
		t.Fatal(e)
	}
	// Simulate a real editor's atomic save in the exact gap after the precheck.
	if e = os.Rename(filepath.Join(d, "editor"), filepath.Join(d, "f")); e != nil {
		t.Fatal(e)
	}
	swapped, e := exchangeChecked(fd, "pending", "f", old, hash)
	if !swapped || !errors.Is(e, ErrConflict) {
		t.Fatal(swapped, e)
	}
	saved, _, _, e := readAt(fd, "pending")
	if e != nil || saved != "external edit" {
		t.Fatal("lost external edit", e)
	}
	current, _, _, e := readAt(fd, "f")
	if e != nil || current != "assistant" {
		t.Fatal("lost assistant version", e)
	}
}
