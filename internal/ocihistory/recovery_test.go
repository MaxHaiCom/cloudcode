package ocihistory

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/MaxHaiCom/cloudcode/internal/ociexchange"
)

func savedPair(t *testing.T, d string) *Store {
	t.Helper()
	s, e := Open(d, testProject)
	if e != nil {
		t.Fatal(e)
	}
	rev, e := s.Save("", []byte("earlier"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Save(rev, []byte("current")); e != nil {
		t.Fatal(e)
	}
	return s
}

func candidate(t *testing.T, s *Store, label string) []byte {
	t.Helper()
	a, e := s.cipher()
	if e != nil {
		t.Fatal(e)
	}
	iv := make([]byte, a.NonceSize())
	if _, e = rand.Read(iv); e != nil {
		t.Fatal(e)
	}
	return a.Seal(iv, iv, []byte(label), []byte(s.project))
}

func TestRotationCrash(t *testing.T) {
	if mode := os.Getenv("CLOUDCODE_ROTATE_FIXTURE"); mode != "" {
		d := os.Getenv("CLOUDCODE_ROTATE_DB")
		s := savedPair(t, d)
		raw := candidate(t, s, "next")
		if e := os.WriteFile(filepath.Join(d, "temp"), raw, 0600); e != nil {
			t.Fatal(e)
		}
		pending, e := s.stage("temp", raw)
		if e != nil || s.anchor.Sync() != nil {
			t.Fatal(e)
		}
		fd := int(s.anchor.Fd())
		if mode != "prepared" && ociexchange.Swap(fd, pending, ".state") != nil {
			t.Fatal("swap")
		}
		if mode == "rotated" && ociexchange.Swap(fd, pending, ".previous") != nil {
			t.Fatal("rotate")
		}
		if mode == "clean" && s.reconcile(pending) != nil {
			t.Fatal("finish")
		}
		os.Exit(27)
	}
	for _, mode := range []string{"prepared", "swapped", "rotated", "clean"} {
		t.Run(mode, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), "db")
			p := exec.Command(os.Args[0], "-test.run=^TestRotationCrash$")
			p.Env = append(os.Environ(), "CLOUDCODE_ROTATE_FIXTURE="+mode, "CLOUDCODE_ROTATE_DB="+d)
			var exit *exec.ExitError
			if !errors.As(p.Run(), &exit) || exit.ExitCode() != 27 {
				t.Fatal("child did not reach crash point")
			}
			s, e := Open(d, testProject)
			if e != nil {
				t.Fatal(e)
			}
			data, _, e := s.Load()
			if e != nil {
				t.Fatal(e)
			}
			s.Close()
			want, prior := "next", "current"
			if string(data) != want {
				t.Fatal("unexpected primary")
			}
			e = Previous(d, testProject, false, func(_ *Store, v []byte) error {
				if string(v) != prior {
					t.Fatal("wrong backup")
				}
				return nil
			})
			if e != nil {
				t.Fatal(e)
			}
			if names, _ := filepath.Glob(filepath.Join(d, ".ocihistory-*")); len(names) > 0 {
				t.Fatal("transaction not cleaned")
			}
		})
	}
}

func TestPersistentConflict(t *testing.T) {
	for _, mode := range []string{"external", "bad-tag", "legacy", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), "db")
			s := savedPair(t, d)
			changed := candidate(t, s, "foreign")
			if e := os.WriteFile(filepath.Join(d, ".state"), changed, 0600); e != nil {
				t.Fatal(e)
			}
			if e := s.atomicWrite(".state", candidate(t, s, "candidate"), true); !errors.Is(e, ErrConflict) {
				t.Fatal(e)
			}
			if _, _, e := s.Load(); !errors.Is(e, ErrConflict) {
				t.Fatal(e)
			}
			s.Close()
			names, _ := filepath.Glob(filepath.Join(d, ".ocihistory-*"))
			if len(names) != 1 {
				t.Fatal("missing displaced")
			}
			path := names[0]
			switch mode {
			case "bad-tag", "legacy":
				alt := path[:len(path)-2] + "zz"
				if mode == "legacy" {
					alt = filepath.Join(d, ".ocihistory-legacy")
				}
				if os.Rename(path, alt) != nil {
					t.Fatal("rename")
				}
				path = alt
			case "duplicate":
				if os.WriteFile(filepath.Join(d, ".ocihistory-extra"), []byte("extra"), 0600) != nil {
					t.Fatal("duplicate")
				}
			}
			for i := 0; i < 2; i++ {
				if _, e := Open(d, testProject); !errors.Is(e, ErrPending) {
					t.Fatal("reopened", e)
				}
				if e := Previous(d, testProject, true, func(*Store, []byte) error { return nil }); !errors.Is(e, ErrPending) {
					t.Fatal("replaced", e)
				}
				b, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(b, changed) {
					t.Fatal("lost displaced data")
				}
			}
		})
	}
}

func TestRecoveryGuards(t *testing.T) {
	d := filepath.Join(t.TempDir(), "db")
	s := savedPair(t, d)
	check := func(_ *Store, data []byte) error {
		if string(data) != "earlier" {
			return ErrInvalid
		}
		return nil
	}
	if e := Previous(d, testProject, true, check); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	s.Close()
	state, backup, key := filepath.Join(d, ".state"), filepath.Join(d, ".previous"), filepath.Join(d, ".key")
	if raw, e := os.ReadFile(backup); e != nil || bytes.Contains(raw, []byte("earlier")) {
		t.Fatal("backup not encrypted")
	}
	if e := Previous(d, testProject, true, check); !errors.Is(e, ErrExists) {
		t.Fatal(e)
	}
	if os.Remove(state) != nil {
		t.Fatal("fixture")
	}
	if e := Previous(d, testProject, true, func(*Store, []byte) error { return ErrInvalid }); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if _, e := os.Stat(state); !os.IsNotExist(e) {
		t.Fatal("published unverified")
	}
	if e := Previous(d, testProject, true, check); e != nil {
		t.Fatal(e)
	}
	if os.Remove(state) != nil || os.Link(backup, backup+"-link") != nil {
		t.Fatal("fixture")
	}
	if e := Previous(d, testProject, true, check); e == nil {
		t.Fatal("hardlink")
	}
	if os.Remove(backup+"-link") != nil || os.Remove(key) != nil {
		t.Fatal("fixture")
	}
	if e := Previous(d, testProject, true, check); e == nil {
		t.Fatal("missing key")
	}
	if _, e := os.Stat(key); !os.IsNotExist(e) {
		t.Fatal("regenerated key")
	}
}
