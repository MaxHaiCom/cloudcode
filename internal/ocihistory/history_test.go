package ocihistory

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const testProject = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestLifecycleEncryptionAndConflict(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	data, rev, err := s.Load()
	if err != nil || data != nil || rev != "" {
		t.Fatalf("initial load = %q %q %v", data, rev, err)
	}
	if _, err := s.Save("", nil); !errors.Is(err, ErrEmpty) {
		t.Fatalf("empty save error = %v", err)
	}
	want := []byte("{\"session\":\"opaque\",\"count\":1}")
	next, err := s.Save("", want)
	if err != nil || len(next) != 64 {
		t.Fatalf("save = %q %v", next, err)
	}
	got, gotRev, err := s.Load()
	if err != nil || !bytes.Equal(got, want) || gotRev != next {
		t.Fatalf("load = %q %q %v", got, gotRev, err)
	}
	if _, err := s.Save("", []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save error = %v", err)
	}
	if _, err := s.Save(next, []byte("updated")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(next, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("second stale save error = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed load error = %v", err)
	}
}

func TestEncryptedAtRestAndPrivateFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("", []byte("secret transcript fragment")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".key", ".state", ".lock"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(name, err)
		}
		if info.Mode().Perm() != fileMode {
			t.Fatalf("%s mode %o", name, info.Mode().Perm())
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".state"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret transcript fragment")) || bytes.Contains(raw, []byte(testProject)) {
		t.Fatal("plaintext leaked into state")
	}
}

func TestOpenValidationAndSingleWriter(t *testing.T) {
	for _, id := range []string{"", "ABC" + testProject[3:], testProject[:63], testProject + "0"} {
		if s, err := Open(filepath.Join(t.TempDir(), "state"), id); s != nil || !errors.Is(err, ErrInvalid) {
			t.Fatalf("id %q = %v %v", id, s, err)
		}
	}
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if other, err := Open(dir, testProject); other != nil || !errors.Is(err, ErrConflict) {
		t.Fatalf("second open = %v %v", other, err)
	}
	linkParent := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, linkParent); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(linkParent, testProject); s != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("symlink dir = %v %v", s, err)
	}
}

func TestTamperAndProjectBinding(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("", []byte("value")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	statePath := filepath.Join(dir, ".state")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(statePath, raw, fileMode); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.Load(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("tampered load = %v", err)
	}
}

func TestMissingKeyCannotRecoverState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir, testProject)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save("", []byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ".key")); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, testProject); s != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing key = %v %v", s, err)
	}
}

func TestConcurrentMethodsRemainSerialized(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"), testProject)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := s.Load()
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
func TestLinkedKeyRejected(t *testing.T) {
	d := filepath.Join(t.TempDir(), "state")
	s, e := Open(d, testProject)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(d, ".key"), filepath.Join(d, "alias")); e != nil {
		t.Fatal(e)
	}
	if s, e = Open(d, testProject); e == nil {
		s.Close()
		t.Fatal("shared key file accepted")
	}
}

func TestDirectorySwapAndCiphertextRace(t *testing.T) {
	d := filepath.Join(t.TempDir(), "state")
	s, e := Open(d, testProject)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	rev, e := s.Save("", []byte("before"))
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.Load(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(d, ".state"), []byte("external change"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.atomicWrite(".state", []byte("pending"), true), ErrConflict) {
		t.Fatal("external edit overwritten silently")
	}
	temp, _ := filepath.Glob(filepath.Join(d, ".ocihistory-*"))
	if len(temp) != 1 {
		t.Fatal("missing displaced data")
	}
	b, e := os.ReadFile(temp[0])
	if e != nil || string(b) != "external change" {
		t.Fatal("lost external change")
	}
	if os.Rename(d, d+"-old") != nil || os.Mkdir(d, 0700) != nil {
		t.Fatal("fixture")
	}
	if _, e = s.Save(rev, []byte("post-swap")); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if files, e := os.ReadDir(d); e != nil || len(files) != 0 {
		t.Fatal("wrote outside original directory")
	}
}
