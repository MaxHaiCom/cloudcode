package main

import (
	"bytes"
	"context"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotateAndResumeEncryptedPages(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	project := digest([]byte(root))
	dir := filepath.Join(base, project)
	db, e := ocihistory.Open(dir, project)
	if e != nil {
		t.Fatal(e)
	}
	old := snapshot{}
	for i := 1; i <= maxEntries; i++ {
		old = append(old, entry{fmt.Sprintf("%08x-0000-4000-9000-000000000000.jsonl", i), []byte(logData), int64(i)})
	}
	current, _ := encode(old)
	if _, e = db.Save("", current); e != nil {
		t.Fatal(e)
	}
	db.Close()
	target := sessionID(old[99].Name)
	round := func(o options, id string, newSession bool) {
		t.Helper()
		h, e := newHost(root, base, o)
		if e != nil {
			t.Fatal(e)
		}
		defer h.close()
		d := t.TempDir()
		e = h.hostSession(context.Background(), func(sock string) error {
			ch, e := begin(sock, d)
			if e != nil {
				return e
			}
			defer ch.Close()
			if newSession {
				if len(ch.logs) > 0 {
					return fmt.Errorf("fresh history disclosure")
				}
			} else if len(ch.logs) != 1 || ch.logs[0].Name != id+".jsonl" {
				return fmt.Errorf("unexpected family")
			}
			f, e := os.OpenFile(filepath.Join(d, "projects", project, id+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
			if e != nil {
				return e
			}
			_, e = f.WriteString(logData)
			f.Close()
			if e != nil {
				return e
			}
			return ch.update(d, true)
		})
		if e != nil {
			t.Fatal(e)
		}
	}
	round(options{}, fixtureID, true)
	if h, e := newHost(root, base, options{resume: "picker"}); e == nil {
		h.close()
		t.Fatal("unbounded picker")
	}
	round(options{resume: target}, target, false)
	round(options{cont: true}, target, false)
	db, e = ocihistory.Open(dir, project)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	b, _, e := db.Load()
	if e != nil {
		t.Fatal(e)
	}
	c, e := loadCatalog(b)
	if e != nil || len(c.heads()) != maxEntries+1 || len(c.Archived) != maxEntries-1 || len(c.Active) != 2 {
		t.Fatal("unexpected count", e)
	}
	view, e := c.selectView(db, sessionInfo{Resume: target})
	if e != nil || len(view) != 1 || string(view[0].Data) != strings.Repeat(logData, 3) {
		t.Fatal("restored family mismatch", e)
	}
	if _, e = c.merge(db, nil, old[:1]); e == nil {
		t.Fatal("cold collision")
	}
	other := sessionID(old[0].Name)
	path := filepath.Join(dir, ".page-"+c.Archived[other].Page)
	raw, e := os.ReadFile(path)
	if e != nil || bytes.Contains(raw, []byte(logData)) || bytes.Contains(raw, []byte(other)) {
		t.Fatal("plaintext on disk", e)
	}
	raw[len(raw)-1] ^= 1
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := c.selectView(db, sessionInfo{Resume: other}); e == nil {
		t.Fatal("tampered page")
	}
	if v, e := c.selectView(db, sessionInfo{}); e != nil || len(v) > 0 {
		t.Fatal("new session affected by unselected page")
	}
}

func TestRotateByBytes(t *testing.T) {
	root := t.TempDir()
	db, e := ocihistory.Open(filepath.Join(root, "state"), digest([]byte(root)))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	jsonl := []byte("{\"x\":\"" + strings.Repeat("x", maxData-9) + "\"}\n")
	c := catalog{Active: snapshot{{fixtureID + ".jsonl", jsonl, 1}}}
	n := snapshot{{"11111111-1111-4111-8111-111111111111.jsonl", []byte(logData), 2}}
	merged, e := c.merge(db, nil, n)
	if e != nil || len(merged.Archived) != 1 || len(merged.Active) != 1 {
		t.Fatal("not rotated", e)
	}
	restored, e := merged.selectView(db, sessionInfo{Resume: fixtureID})
	if e != nil || len(restored) != 1 || !bytes.Equal(jsonl, restored[0].Data) {
		t.Fatal("lost data", e)
	}
}
