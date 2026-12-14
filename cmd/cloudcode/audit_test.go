package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

func TestMissingIndexAndVerify(t *testing.T) {
	for _, mode := range []string{"marker", "archive"} {
		t.Run(mode, func(t *testing.T) {
			root, base := t.TempDir(), t.TempDir()
			id := digest([]byte(root))
			dir := filepath.Join(base, id)
			if verifySessions(base, id) != nil {
				t.Fatal("empty")
			}
			if _, e := os.Lstat(dir); !os.IsNotExist(e) {
				t.Fatal("created store")
			}
			db, e := ocihistory.Open(dir, id)
			if e != nil {
				t.Fatal(e)
			}
			active := snapshot{{fixtureID + ".jsonl", []byte(logData), 1}}
			raw, _ := encode(active)
			rev, e := db.Save("", raw)
			if e != nil {
				t.Fatal(e)
			}
			var page string
			if mode == "archive" {
				page, e = db.SealPage(raw)
				if e != nil {
					t.Fatal(e)
				}
				index := catalog{Archived: map[string]storedHead{fixtureID: {page, 1, len(logData)}}}
				raw, e = index.marshal()
				if e != nil {
					t.Fatal(e)
				}
				if _, e = db.Save(rev, raw); e != nil {
					t.Fatal(e)
				}
				if os.Remove(filepath.Join(dir, ".initialized")) != nil || os.Remove(filepath.Join(dir, ".previous")) != nil {
					t.Fatal("simulate legacy")
				}
			}
			if db.Close() != nil || projectCommand([]string{"sessions", "--verify"}, root, base) != nil {
				t.Fatal("verify")
			}
			db, e = ocihistory.Open(dir, id)
			if e != nil {
				t.Fatal(e)
			}
			live, away := filepath.Join(dir, ".state"), filepath.Join(dir, "saved-index")
			if os.Rename(live, away) != nil {
				t.Fatal("move")
			}
			if _, _, e = db.Load(); !errors.Is(e, ocihistory.ErrMissingIndex) {
				t.Fatal("load", e)
			}
			if _, e = db.Save("", raw); !errors.Is(e, ocihistory.ErrMissingIndex) {
				t.Fatal("overwrite", e)
			}
			db.Close()
			for _, args := range [][]string{{"sessions"}, {"sessions", "--verify"}, {"usage"}} {
				if e = projectCommand(args, root, base); !errors.Is(e, ocihistory.ErrMissingIndex) {
					t.Fatal(args, e)
				}
			}
			if h, e := newHost(root, base, options{}); e == nil {
				h.close()
				t.Fatal("reset damaged store")
			}
			if os.Rename(away, live) != nil || verifySessions(base, id) != nil {
				t.Fatal("restore")
			}
			heads, e := localHeads(base, id)
			if e != nil || len(heads) != 1 || heads[0].id != fixtureID {
				t.Fatal("lost UUID", e)
			}
			if page != "" {
				if os.WriteFile(filepath.Join(dir, ".page-"+page), []byte("corrupt"), 0600) != nil || !errors.Is(verifySessions(base, id), errPage) {
					t.Fatal("corrupt page undetected")
				}
			}
		})
	}
}

func TestChildBeforeMain(t *testing.T) {
	orphan := fixtureID + "/subagents/agent-child.jsonl"
	raw, _ := json.Marshal([]delta{{orphan, 0, []byte("{}\n"), 1}})
	if _, e := applyChanges(nil, raw); e == nil {
		t.Fatal("host accepted orphan")
	}
	if e := withHost(t, options{}, func(h *host, s, d string) error {
		ch, e := begin(s, d)
		if e != nil {
			return e
		}
		defer ch.Close()
		dir := filepath.Join(d, "projects", ch.Project)
		child := filepath.Join(dir, orphan)
		parent := filepath.Join(dir, fixtureID+".jsonl")
		other := filepath.Join(dir, "11111111-2222-3333-4444-555555555555.jsonl")
		if os.MkdirAll(filepath.Dir(child), 0700) != nil || os.WriteFile(parent, []byte("{"), 0600) != nil || os.WriteFile(child, []byte("{}\n"), 0600) != nil {
			return invalid
		}
		if ch.update(d, false) != nil || len(ch.logs) != 0 {
			return invalid
		}
		if b, _, e := h.history.Load(); e != nil || len(b) != 0 {
			return invalid
		}
		if os.WriteFile(other, []byte("{}\n"), 0600) != nil || ch.update(d, false) != nil || len(ch.logs) != 1 || !errors.Is(ch.update(d, true), errChanging) {
			return invalid
		}
		if os.WriteFile(parent, []byte("{}\n"), 0600) != nil || ch.update(d, true) != nil || len(ch.logs) != 3 {
			return invalid
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestLongPrefixRecheck(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, fixtureID+".jsonl")
	data := []byte(strings.Repeat("{\"x\":1}\n", 1<<17))
	if os.WriteFile(p, data, 0600) != nil {
		t.Fatal("fixture")
	}
	raw, e := capture(dir)
	if e != nil {
		t.Fatal(e)
	}
	prev, e := decode(raw)
	if e != nil {
		t.Fatal(e)
	}
	st, _ := os.Stat(p)
	data[len(data)-3] = '2'
	if os.WriteFile(p, data, 0600) != nil || os.Chtimes(p, st.ModTime(), st.ModTime()) != nil {
		t.Fatal("rewrite")
	}
	if _, _, e = checkpoint(dir, prev); e == nil {
		t.Fatal("same-length rewrite ignored")
	}
}
