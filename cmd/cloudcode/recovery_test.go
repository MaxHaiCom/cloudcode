package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

func TestPreviousSessions(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	id := digest([]byte(root))
	dir := filepath.Join(base, id)
	sessions := func(args ...string) error { return projectCommand(append([]string{"sessions"}, args...), root, base) }
	if e := sessions("--previous"); !errors.Is(e, ocihistory.ErrNoBackup) {
		t.Fatal(e)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("unexpected project")
	}
	db, e := ocihistory.Open(dir, id)
	if e != nil {
		t.Fatal(e)
	}
	data, e := encode(snapshot{{fixtureID + ".jsonl", []byte(logData), 1}})
	if e != nil {
		t.Fatal(e)
	}
	first, e := db.Save("", data)
	if e != nil {
		t.Fatal(e)
	}
	page, e := db.SealPage(data)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := (catalog{Archived: map[string]storedHead{fixtureID: {page, 1, len(logData)}}}).marshal()
	if e != nil {
		t.Fatal(e)
	}
	rev, e := db.Save(first, raw)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Save(rev, data); e != nil {
		t.Fatal(e)
	}
	db.Close()
	if e := sessions("--recover"); !errors.Is(e, ocihistory.ErrExists) {
		t.Fatal("overwrote primary", e)
	}
	if e := sessions("--previous"); e != nil {
		t.Fatal(e)
	}
	index := filepath.Join(dir, ".state")
	if os.Remove(index) != nil {
		t.Fatal("fixture")
	}
	p := filepath.Join(dir, ".page-"+page)
	if os.Rename(p, p+".aside") != nil {
		t.Fatal("move")
	}
	for _, flag := range []string{"--previous", "--recover"} {
		if e := sessions(flag); !errors.Is(e, errPage) {
			t.Fatal(flag, e)
		}
	}
	if _, e := os.Stat(index); !os.IsNotExist(e) {
		t.Fatal("failed verification published index")
	}
	if os.Rename(p+".aside", p) != nil {
		t.Fatal("return")
	}
	if e = sessions("--recover"); e != nil {
		t.Fatal(e)
	}
	for _, a := range [][]string{{"--verify"}, {"--capacity"}, {"--capacity", fixtureID}, {"--previous"}} {
		if e := sessions(a...); e != nil {
			t.Fatal(a, e)
		}
	}
	if sessions("--capacity", "bad") == nil || sessions("--recover", "bad") == nil {
		t.Fatal("accepted bad arguments")
	}
	heads, e := localHeads(base, id)
	if e != nil || len(heads) != 1 || !heads[0].archived || heads[0].id != fixtureID {
		t.Fatal("recovered wrong state")
	}
}

func TestExplicitDevLimit(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	if os.Mkdir(filepath.Join(root, ".git"), 0700) != nil {
		t.Fatal("marker")
	}
	args := []string{"--dev"}
	for i := 1; i <= 1025; i++ {
		path := fmt.Sprintf("file%04d.go", i)
		args = append(args, "--file", path)
		if i <= 129 && os.WriteFile(filepath.Join(root, path), []byte("package fixture\n"), 0600) != nil {
			t.Fatal("fixture")
		}
		if i == 128 || i == 129 || i == 1024 || i == 1025 {
			o, e := parse(args)
			if (e == nil) != (i <= 1024) {
				t.Fatal(i, e)
			}
			if i == 129 {
				if e := o.resolve(root, base); e != nil || len(o.files) != 129 || len(o.rights()) != 0 {
					t.Fatal(i, e)
				}
			}
			if _, e = parse(args[1:]); (e == nil) != (i <= 128) {
				t.Fatal("non-dev", i, e)
			}
		}
	}
}

func TestPlanRejectsChangedAdapter(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	dir, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	exe := filepath.Join(dir, "adapter")
	if os.WriteFile(exe, nil, 0700) != nil {
		t.Fatal("fixture")
	}
	args := []string{"--mcp", "review=" + exe}
	if e := projectCommand(append([]string{"plan"}, args...), root, base); !errors.Is(e, badAdapter) {
		t.Fatal(e)
	}
	o, e := parse(args)
	if e != nil || os.WriteFile(exe, []byte("first"), 0700) != nil {
		t.Fatal("prepare")
	}
	if e = o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	if os.WriteFile(exe, []byte("other"), 0700) != nil {
		t.Fatal("replace")
	}
	if h, e := newHost(root, base, o); e == nil {
		h.close()
		t.Fatal("accepted replaced executable")
	}
}
