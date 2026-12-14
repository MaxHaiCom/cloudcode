package ocifiles

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCheckpointGuards(t *testing.T) {
	for _, mode := range []string{"failed", "cancel", "replace", "sync", "create-sync", "parent"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "file.go")
			s, e := Open(root, []string{"file.go"})
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			hash := "new"
			if mode != "create-sync" {
				if os.WriteFile(path, []byte("original"), 0600) != nil {
					t.Fatal("fixture")
				}
				_, hash, e = s.Read("file.go")
				if e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			s.BeforeWrite(func(c Change) error {
				calls++
				if c.Path != "file.go" || c.Created != (mode == "create-sync") || !c.Created && string(c.Before) != "original" {
					t.Fatal("wrong preimage")
				}
				switch mode {
				case "failed":
					return errors.New("disk full")
				case "cancel":
					cancel()
				case "replace":
					if os.WriteFile(path, []byte("external"), 0600) != nil {
						t.Fatal("fixture")
					}
				case "parent":
					if os.Rename(root, root+"-away") != nil || os.Mkdir(root, 0700) != nil {
						t.Fatal("move")
					}
				}
				return nil
			})
			if mode == "sync" || mode == "create-sync" {
				s.syncParent = func(*os.File) error { return errors.New("sync") }
			}
			if _, e = s.WriteContext(ctx, "file.go", hash, "after"); e == nil || calls != 1 {
				t.Fatal("confirmed fault", e, calls)
			}
			want := "original"
			switch mode {
			case "sync", "create-sync":
				if !errors.Is(e, ErrUnconfirmed) {
					t.Fatal(e)
				}
				want = "after"
				if _, e = s.Write("file.go", "new", "again"); !errors.Is(e, ErrClosed) {
					t.Fatal("accepted retry")
				}
			case "failed":
				if !errors.Is(e, ErrCheckpoint) {
					t.Fatal(e)
				}
			case "replace":
				want = "external"
			case "parent":
				if _, e := os.Lstat(path); !os.IsNotExist(e) {
					t.Fatal("wrote into replaced root")
				}
				path = filepath.Join(root+"-away", "file.go")
			}
			if b, e := os.ReadFile(path); e != nil || string(b) != want {
				t.Fatal("unexpected file state", e)
			}
		})
	}
}

func TestCheckpointSkipsRejectedAndNoop(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "file.go"), []byte("body"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := Open(root, []string{"file.go"})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	s.BeforeWrite(func(Change) error { t.Fatal("backup of rejected write"); return nil })
	_, hash, e := s.Read("file.go")
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"new", "wrong"} {
		if _, e = s.Write("file.go", v, "oops"); !errors.Is(e, ErrConflict) {
			t.Fatal(e)
		}
	}
	if same, e := s.Write("file.go", hash, "body"); e != nil || same != hash {
		t.Fatal(e)
	}
}
