package main

import (
	"context"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDevelopmentScopes(t *testing.T) {
	root := t.TempDir()
	base := t.TempDir()
	put := func(p string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, p), []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("read.go")
	o, _ := parse([]string{"--dev"})
	if o.resolve(root, base) == nil {
		t.Fatal("accepted non-project")
	}
	for _, dir := range []string{"src", ".git", "private", "node_modules"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"src/real.swift", "node_modules/dep.ts", "private/hidden.go", "token.ts", ".hidden.go", "README.md", "package.json", "rules.go"} {
		put(p)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	o, e := parse([]string{"--dev", "--file", "read.go", "--edit", "README.md", "--rules", "rules.go"})
	if e != nil {
		t.Fatal(e)
	}
	if e = o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	if !o.local.Git || !o.preview || len(o.files) != 4 {
		t.Fatalf("scope %v", o.files)
	}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	s := liveStore{ctx, h.files, h.writable}
	if !h.info.Write || !slices.Equal(s.Writable(), []string{"README.md", "src/real.swift"}) {
		t.Fatalf("writes %v", s.Writable())
	}
	for _, p := range []string{"read.go", "rules.go"} {
		_, hash, e := s.Read(p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Write(p, hash, "overwrite"); e == nil {
			t.Fatal("readonly became writable", p)
		}
	}
	put("existing.go")
	for _, p := range []string{"link/unsafe.go", "../escape.go", "private/x.ts", "node_modules/x.ts", ".git/x.ts", "api_key.ts", "src/.env", "missing/file.go", "existing.go", "package.json", "src/new.json"} {
		if _, e = s.Write(p, "new", "bad"); e == nil {
			t.Fatal("created", p)
		}
		if _, _, e = s.Read(p); e == nil || slices.Contains(s.Writable(), p) {
			t.Fatal("granted after conflict", p)
		}
	}
	v, e := s.Write("src/new.ts", "new", "first")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Write("src/new.ts", v, "second"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Write("src/new.ts", v, "third"); e == nil {
		t.Fatal("accepted stale hash")
	}
	stop()
	if _, e = s.Write("src/after.ts", "new", "bad"); e == nil || len(s.Writable()) != 0 {
		t.Fatal("retained grant")
	}
	locked, e := ocifiles.Open(root, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer locked.Close()
	if _, e = locked.Write("unlisted.go", "new", ""); e == nil {
		t.Fatal("default grant expanded")
	}
	for _, a := range [][]string{{"save", "bad", "--dev"}, {"peer", "--dev"}, {"plan", "--dev", "--tree", "."}, {"plan", "--dev", "--preset", "bad"}} {
		if projectCommand(a, root, base) == nil {
			t.Fatal("ambiguous", a)
		}
	}
}

func TestDevelopmentLimit(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < ocifiles.DevelopmentLimit-1; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%04d.go", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ocifiles.Discover(root, "."); err == nil {
		t.Fatal("existing tree limit removed")
	}
	files, e := ocifiles.DiscoverProject(root)
	if e != nil || len(files) != ocifiles.DevelopmentLimit-1 {
		t.Fatal(e, len(files))
	}
	s, e := ocifiles.Open(root, files)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	s.EnableDevelopment(nil)
	if _, e = s.Write("last.go", "new", ""); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Write("extra.go", "new", ""); e == nil {
		t.Fatal("exceeded limit")
	}
	if e = os.WriteFile(filepath.Join(root, "overflow.go"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ocifiles.DiscoverProject(root); e == nil {
		t.Fatal("silently truncated")
	}
}
