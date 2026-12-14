package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIncompleteSibling(t *testing.T) {
	e := withHost(t, options{}, func(h *host, s, d string) error {
		ch, e := begin(s, d)
		if e != nil {
			return e
		}
		defer ch.Close()
		project := filepath.Join(d, "projects", ch.Project)
		file := filepath.Join(project, fixtureID+".jsonl")
		child := filepath.Join(project, fixtureID, "subagents", "agent-test.jsonl")
		if e = os.MkdirAll(filepath.Dir(child), 0700); e != nil {
			return e
		}
		for i := 1; i <= 8; i++ {
			partial := ""
			if i > 3 {
				partial = "{\"pending\""
			}
			data := strings.Repeat("{}\n", i)
			if os.WriteFile(file, []byte(data+"{"), 0600) != nil || os.WriteFile(child, []byte(partial), 0600) != nil {
				return invalid
			}
			if e = ch.update(d, false); e != nil {
				return e
			}
			saved, _, e := h.history.Load()
			if e != nil {
				return e
			}
			c, e := loadCatalog(saved)
			if e != nil || len(c.Active) != 1 || string(c.Active[0].Data) != data {
				return invalid
			}
		}
		if !errors.Is(ch.update(d, true), errChanging) {
			return invalid
		}
		if os.WriteFile(file, []byte(strings.Repeat("{}\n", 9)), 0600) != nil || os.WriteFile(child, []byte("{\"pending\":false}\n"), 0600) != nil {
			return invalid
		}
		if e = ch.update(d, true); e != nil {
			return e
		}
		if len(ch.logs) != 2 {
			return invalid
		}
		if os.WriteFile(file, []byte("{\"rewrite\":1}\n"), 0600) != nil {
			return invalid
		}
		if _, _, e = checkpoint(project, ch.logs); e == nil {
			return invalid
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestScopedIgnore(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	put := func(p, data string) {
		t.Helper()
		path := filepath.Join(root, p)
		if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte(data), 0600) != nil {
			t.Fatal(p)
		}
	}
	put("package.json", "{}")
	put(".gitignore", "outbox/\n*.skip.ts\n!keep.skip.ts\n/app/ignored.go\napp/branch/*\n!app/branch/sub/\n*.ignore.go\n!permitted.ignore.go\n")
	put("app/PERMITTED.ignore.go", "not granted")
	put("app/branch/sub/keep.go", "data")
	put("app/branch/drop.go", "data")
	put("app/.gitignore", "deep/\n*.m\n!main.m\n")
	for _, p := range []string{"app/a.go", "app/keep.skip.ts", "app/ignored.go", "app/deep/test.go", "app/main.m", "app/drop.m", "app/f.skip.ts", "app/child/.git/config", "app/child/a.go", "other/a.go", "outbox/file.ts"} {
		put(p, "fixture")
	}
	for _, a := range [][]string{{"--scope", "app"}, {"--dev", "--scope", "outbox"}, {"--dev", "--scope", "app/child"}, {"--dev", "--scope", "app", "--edit", "other/a.go"}, {"--dev", "--scope", "app", "--rules", "other/a.go"}, {"--dev", "--scope", "app/deep"}} {
		o, e := parse(a)
		if e == nil && o.resolve(root, base) == nil {
			t.Fatal("accepted", a)
		}
	}
	o, e := parse([]string{"--dev", "--scope", "app"})
	if e != nil {
		t.Fatal(e)
	}
	if e = o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(o.files, []string{"app/a.go", "app/branch/sub/keep.go", "app/keep.skip.ts", "app/main.m"}) {
		t.Fatal(o.files)
	}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	s := liveStore{context.Background(), h.files, h.writable}
	if s.Scope() != "app" {
		t.Fatal("wrong scope")
	}
	for _, p := range []string{"other/new.go", "app/child/new.go", "app/deep/new.go", "app/hide.skip.ts", "app/new.m", "app/../new.go", "new.go"} {
		if _, e := s.Write(p, "new", "test"); e == nil {
			t.Fatal("write", p)
		}
	}
	if _, e := s.Write("app/new.ts", "new", "data"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Write("app/branch/sub/new.go", "new", "safe"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Write("app/branch/new.go", "new", "bad"); e == nil {
		t.Fatal("ignored child")
	}
	sub, _ := parse([]string{"--dev", "--scope", "app/branch/sub"})
	if e = sub.resolve(root, base); e != nil || len(sub.files) != 2 {
		t.Fatal("unignored subtree", e)
	}
	put("app/.gitignore", "later.go\n")
	if _, e := s.Write("app/later.go", "new", ""); e == nil {
		t.Fatal("ignored live rule")
	}
	if e = os.Symlink(filepath.Join(root, "package.json"), filepath.Join(root, "other/.gitignore")); e != nil {
		t.Fatal(e)
	}
	o, _ = parse([]string{"--dev"})
	if o.resolve(root, base) == nil {
		t.Fatal("followed symlink")
	}
}
