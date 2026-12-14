package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacReviewGrant(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "sample.go")
	if os.WriteFile(file, []byte("package test\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	o := options{files: []string{"sample.go"}}
	var b bytes.Buffer
	if reviewTask(&b, root, o) != nil || strings.Contains(b.String(), "package test") || strings.Contains(b.String(), root) {
		t.Fatal("body or absolute path disclosure")
	}
	var r feedback
	if json.Unmarshal([]byte(strings.Split(b.String(), "\n")[1]), &r) != nil || len(r.Files) != 1 {
		t.Fatal("contract")
	}
	r.Findings = []finding{{r.Files[0], 1, "low", "合成意见"}}
	o.review = "review.json"
	put := func() {
		data, _ := json.Marshal(r)
		if os.WriteFile(filepath.Join(root, o.review), data, 0600) != nil {
			t.Fatal("review")
		}
	}
	put()
	if e := o.resolve(root, t.TempDir()); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, t.TempDir(), o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	s := reviewedStore{liveStore{context.Background(), h.files, h.writable}, *h.report}
	if _, e := s.Review(); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.Read("review.json"); e == nil {
		t.Fatal("raw report exposed")
	}
	r.Findings[0].Line = 2
	put()
	if _, e := loadReview(root, o.review, h.files); e == nil {
		t.Fatal("bad range")
	}
	r.Files[0].Path = "../test.go"
	put()
	if _, e := loadReview(root, o.review, h.files); e == nil {
		t.Fatal("outside scope")
	}
	if os.WriteFile(file, []byte("package changed\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if _, e := s.Review(); e == nil {
		t.Fatal("stale review")
	}
}

func TestProjectTreeAndPreviewPlan(t *testing.T) {
	root, base := t.TempDir(), filepath.Join(t.TempDir(), "presets")
	put := func(p string) {
		t.Helper()
		path := filepath.Join(root, p)
		if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte("test"), 0600) != nil {
			t.Fatal("fixture", p)
		}
	}
	for _, p := range []string{"src/a.swift", "src/位置/b.ts", "src/.env", "src/.hidden/test.py", "src/nested/.git/test.py", "src/nested/forbidden.ts", "src/config.py", "src/node_modules/lib.js", "src/cookies.js", "src/debug.json", "src/vendor/skip.swift", "src/x\u202e.js", "src/link.go", "src/unsafe.go", "CLAUDE.md"} {
		put(p)
	}
	if os.Symlink("a.swift", filepath.Join(root, "src/alias.swift")) != nil || os.Symlink("位置", filepath.Join(root, "src/d")) != nil || os.Link(filepath.Join(root, "src/link.go"), filepath.Join(root, "src/hard.go")) != nil || os.Chmod(filepath.Join(root, "src/unsafe.go"), 0666) != nil {
		t.Fatal("fixture")
	}
	if e := projectCommand([]string{"save", "daily", "--tree", "src", "--edit", "src/a.swift", "--rules", "CLAUDE.md"}, root, base); e != nil {
		t.Fatal(e)
	}
	put("src/new.go")
	o, e := parse([]string{"--preset", "daily", "--preview"})
	if e != nil || o.resolve(root, base) != nil || !o.preview || len(o.files) != 2 || len(o.rights()) != 1 || !o.rights()["src/a.swift"] || !strings.Contains(strings.Join(o.files, ","), "b.ts") {
		t.Fatal("bad snapshot", o)
	}
	for _, v := range []string{"plan --tree src/nested", "plan --tree src/d", "plan --tree .git", "plan --tree ../", "plan --tree src --write --file CLAUDE.md", "plan --edit-tree src --file src/a.swift", "plan --tree src --preset daily", "plan --edit src/alias.swift", "plan --edit src/hard.go", "plan --file src/unsafe.go", "plan --file src/missing.go", "plan --rules gone", "plan --edit gone/missing.go", "save web --tree src --preview", "plan --file src"} {
		if e := projectCommand(strings.Fields(v), root, base); e == nil {
			t.Fatal("accepted", v)
		}
	}
	o, _ = parse([]string{"--edit-tree", "src", "--edit", "src/new2.go"})
	if e := o.resolve(root, base); e != nil || len(o.rights()) != 4 || !o.create["src/new2.go"] {
		t.Fatal(e)
	}
	for i := 0; i < 130; i++ {
		put(fmt.Sprintf("lib/f%d.go", i))
	}
	if e := projectCommand([]string{"plan", "--tree", "lib"}, root, base); e == nil {
		t.Fatal("limit silently truncated")
	}
}

func TestLocalPickerBeforeLargeResume(t *testing.T) {
	base := t.TempDir()
	id := digest([]byte(t.TempDir()))
	db, e := ocihistory.Open(filepath.Join(base, id), id)
	if e != nil {
		t.Fatal(e)
	}
	other := "11111111-1111-1111-1111-111111111111"
	data := []byte("{\"data\":\"" + strings.Repeat("x", maxData/2-16) + "\"}\n")
	all := snapshot{{other + ".jsonl", data, 1}, {fixtureID + ".jsonl", data, 2}}
	raw, e := encode(all)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Save("", raw); e != nil {
		t.Fatal(e)
	}
	db.Close()
	var shown bytes.Buffer
	chosen, e := pickSession(base, id, strings.NewReader("1\n"), &shown)
	if e != nil || chosen != fixtureID || strings.Contains(shown.String(), "xxxx") {
		t.Fatal("selection")
	}
	visible, e := selectLogs(all, sessionInfo{Resume: chosen})
	if e != nil || len(visible) != 1 || visible[0].Name != fixtureID+".jsonl" {
		t.Fatal("unrelated history")
	}
	visible[0].Data = append(visible[0].Data, logData...)
	if validate(visible) != nil || fitsSnapshot(append(append(snapshot{}, all[0]), visible...)) {
		t.Fatal("wrong boundary")
	}
}
