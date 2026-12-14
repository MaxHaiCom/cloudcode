package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testChanges(t *testing.T, root, base string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	e := changeCommand(root, base, digest([]byte(root)), args, &out)
	return out.String(), e
}
func latestEdit(t *testing.T, root, base string) string {
	t.Helper()
	out, e := testChanges(t, root, base, "changes")
	lines := strings.Split(out, "\n")
	if e != nil || len(lines) < 3 || strings.Contains(out, "PRIVATE_CONTENT") {
		t.Fatal("unexpected list", e)
	}
	parts := strings.Fields(lines[1])
	if len(parts) == 0 || !checkpointID(parts[0]) {
		t.Fatal("missing ID")
	}
	return parts[0]
}
func TestMacChanges(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	id := digest([]byte(root))
	path := "中文 example.go"
	old := "PRIVATE_CONTENT\nold\n"
	next := "PRIVATE_CONTENT\nnew\x1b[31m\u202e\n"
	target := filepath.Join(root, path)
	if e := os.WriteFile(target, []byte(old), 0640); e != nil {
		t.Fatal(e)
	}
	// The full verifier uses umask 077. Establish the actual baseline explicitly.
	if e := os.Chmod(target, 0640); e != nil {
		t.Fatal(e)
	}
	if st, e := os.Stat(target); e != nil || st.Mode().Perm() != 0640 {
		t.Fatal("fixture permissions", e)
	}
	if _, e := testChanges(t, root, base, "changes"); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(editDir(base, id)); !os.IsNotExist(e) {
		t.Fatal("initialized from inspection")
	}
	h, e := newHost(root, base, options{files: []string{path, "new.go"}, edit: []string{path, "new.go"}})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	s := liveStore{context.Background(), h.files, h.writable}
	if _, e = s.Write(path, digest([]byte(old)), next); e != nil {
		t.Fatal(e)
	}
	key := latestEdit(t, root, base)
	if _, e = testChanges(t, root, base, "undo", key); e == nil {
		t.Fatal("active session should be locked")
	}
	if _, e = s.Write("new.go", "new", "PRIVATE_CONTENT"); e != nil {
		t.Fatal(e)
	}
	created := latestEdit(t, root, base)
	h.close()
	if out, e := testChanges(t, root, base, "diff", key); e != nil || !strings.Contains(out, "-old") || !strings.Contains(out, "+new") || strings.ContainsAny(out, "\x1b\u202e") {
		t.Fatal("unsafe diff", e)
	}
	if _, e := testChanges(t, root, base, "undo", created); e == nil {
		t.Fatal("creation was deleted")
	}
	if out, e := testChanges(t, root, base, "diff", created); e != nil || !strings.Contains(out, "+PRIVATE_CONTENT") {
		t.Fatal("creation diff", e)
	}
	for _, name := range []string{".state", ".previous"} {
		raw, e := os.ReadFile(filepath.Join(editDir(base, id), name))
		if e != nil || bytes.Contains(raw, []byte("PRIVATE_CONTENT")) || bytes.Contains(raw, []byte(path)) {
			t.Fatal("plaintext leak", e)
		}
	}
	if _, e := testChanges(t, root, base, "undo", key); e != nil {
		t.Fatal(e)
	}
	if data, e := os.ReadFile(target); e != nil || string(data) != old {
		t.Fatal("restore failed", e)
	}
	if st, e := os.Stat(target); e != nil || st.Mode().Perm() != 0640 {
		t.Fatal("changed permissions", e)
	}
	if _, e := testChanges(t, root, base, "undo", key); !errors.Is(e, staleChange) {
		t.Fatal("replayed", e)
	}
	reverse := latestEdit(t, root, base)
	if _, e := testChanges(t, root, base, "undo", reverse); e != nil {
		t.Fatal(e)
	}
	if data, e := os.ReadFile(target); e != nil || string(data) != next {
		t.Fatal("reverse failed", e)
	}
	last := latestEdit(t, root, base)
	if e := os.WriteFile(target, []byte("editor"), 0640); e != nil {
		t.Fatal(e)
	}
	for _, cmd := range []string{"undo", "diff"} {
		if _, e := testChanges(t, root, base, cmd, last); !errors.Is(e, staleChange) {
			t.Fatal("accepted edit", e)
		}
	}
	if data, e := os.ReadFile(target); e != nil || string(data) != "editor" {
		t.Fatal("lost editor content", e)
	}
	if os.WriteFile(target+"-replacement", []byte(next), 0640) != nil || os.Rename(target+"-replacement", target) != nil {
		t.Fatal("replace")
	}
	if _, e := testChanges(t, root, base, "undo", last); !errors.Is(e, staleChange) {
		t.Fatal("replaced inode", e)
	}
	if os.WriteFile(filepath.Join(editDir(base, id), ".state"), []byte("tampered"), 0600) != nil {
		t.Fatal("fixture")
	}
	h, e = newHost(root, base, options{files: []string{path}, edit: []string{path}})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	if _, e = h.files.Write(path, digest([]byte(next)), "bad"); !errors.Is(e, ocifiles.ErrCheckpoint) {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(target); e != nil || string(b) != next {
		t.Fatal("wrote without checkpoint")
	}
}

func TestCheckpointRetention(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	id := digest([]byte(root))
	db, e := ocihistory.Open(editDir(base, id), editProject(id))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c := ocifiles.Change{Path: "f.go", Before: []byte("test"), After: digest([]byte("x"))}
	var last string
	for i := 0; i < maxCheckpoints+2; i++ {
		last, e = addCheckpoint(db, c)
		if e != nil {
			t.Fatal(e)
		}
	}
	entries, _, e := readCheckpoints(db)
	if e != nil || len(entries) != maxCheckpoints || entries[0].ID != last {
		t.Fatal(e)
	}
}

func TestCheckpointByteBudget(t *testing.T) {
	db, e := ocihistory.Open(filepath.Join(t.TempDir(), "ledger"), digest([]byte("fixture")))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c := ocifiles.Change{Path: "f.go", Before: bytes.Repeat([]byte{'x'}, 256<<10), After: digest([]byte("after"))}
	var rows []editCheckpoint
	for i := 0; i < 16; i++ {
		rows = append(rows, editCheckpoint{fmt.Sprintf("%016x", i), 1, c})
	}
	raw, e := json.Marshal(rows)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Save("", raw); e != nil {
		t.Fatal(e)
	}
	last, e := addCheckpoint(db, c)
	if e != nil {
		t.Fatal(e)
	}
	rows, _, e = readCheckpoints(db)
	if e != nil || len(rows) != 16 || rows[0].ID != last || rows[15].ID != fmt.Sprintf("%016x", 14) {
		t.Fatal("did not rotate at 4 MiB", e)
	}
}

func TestUnpublishedUndoCannotRebind(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	id := digest([]byte(root))
	p := filepath.Join(root, "f.go")
	if e := os.WriteFile(p, []byte("a"), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, base, options{files: []string{"f.go"}, edit: []string{"f.go"}})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	hash, e := h.files.Write("f.go", digest([]byte("a")), "b")
	if e != nil {
		t.Fatal(e)
	}
	old := latestEdit(t, root, base)
	if _, e = h.files.Write("f.go", hash, "c"); e != nil {
		t.Fatal(e)
	}
	db, e := ocihistory.Open(editDir(base, id), editProject(id))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	entries, _, e := readCheckpoints(db)
	if e != nil || len(entries) != 2 {
		t.Fatal(e)
	}
	target := entries[0].Change
	h.files.BeforeWrite(func(v ocifiles.Change) error {
		v.Restores = target.Source
		if _, e = addCheckpoint(db, v); e != nil {
			t.Fatal(e)
		}
		return errors.New("interrupted before publish")
	})
	if e = h.files.Restore(context.Background(), target); !errors.Is(e, ocifiles.ErrCheckpoint) {
		t.Fatal(e)
	}
	db.Close()
	h.close()
	if b, e := os.ReadFile(p); e != nil || string(b) != "c" {
		t.Fatal("unexpected publication", e)
	}
	if os.WriteFile(p+".else", []byte("b"), 0600) != nil || os.Rename(p+".else", p) != nil {
		t.Fatal("fixture")
	}
	if _, e := testChanges(t, root, base, "undo", old); !errors.Is(e, staleChange) {
		t.Fatal("granted old write", e)
	}
}

func TestLargeLocalDiff(t *testing.T) {
	b := strings.Repeat("0123456789 before\n", 14000)
	a := strings.Repeat("0123456789 after\n", 14000)
	if e := showDiff(ocifiles.Change{Path: "d.go", Before: []byte(b)}, a, io.Discard); e != nil {
		t.Fatal(e)
	}
}

func TestReadOnlyDevelopment(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "locked.go"), []byte("package main"), 0444); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(root, "locked.go"), 0444); e != nil {
		t.Fatal(e)
	}
	for name, body := range map[string]string{"go.mod": "module demo", "src.go": "package main"} {
		if os.WriteFile(filepath.Join(root, name), []byte(body), 0600) != nil {
			t.Fatal(name)
		}
	}
	for _, flags := range [][]string{{"--edit", "src.go"}, {"--write", "--file", "src.go"}, {"--edit-tree", "."}, {"--test", "python"}, {"--mcp", "other=/tmp/exe"}, {"--preset", "daily"}} {
		if _, e := parse(append([]string{"--dev", "--read-only"}, flags...)); e == nil {
			t.Fatal(flags)
		}
	}
	if _, e := parse([]string{"--read-only"}); e == nil {
		t.Fatal("missing dev")
	}
	o, e := parse([]string{"--dev", "--read-only"})
	if e != nil {
		t.Fatal(e)
	}
	if e = o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	s := liveStore{context.Background(), h.files, h.writable}
	if _, _, e := s.Read("locked.go"); e != nil {
		t.Fatal("missed read-only source", e)
	}
	_, hash, e := s.Read("src.go")
	if e != nil || h.info.Write || s.Development() || len(s.Writable()) != 0 {
		t.Fatal("grant", e)
	}
	if _, e = s.Write("src.go", hash, "bad"); e == nil {
		t.Fatal("edited")
	}
	if _, e = s.Write("new.go", "new", "bad"); e == nil {
		t.Fatal("created")
	}
	if _, e = os.Stat(editDir(base, h.info.Project)); !os.IsNotExist(e) {
		t.Fatal("checkpoint created")
	}
}

func TestLinkedCheckpoints(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	target := filepath.Join(root, "file.go")
	if os.WriteFile(target, []byte("a"), 0600) != nil {
		t.Fatal("fixture")
	}
	h, e := newHost(root, base, options{files: []string{"file.go"}, edit: []string{"file.go"}})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	hash := digest([]byte("a"))
	var ids []string
	for _, text := range []string{"b", "c", "d"} {
		hash, e = h.files.Write("file.go", hash, text)
		if e != nil {
			t.Fatal(e)
		}
		ids = append(ids, latestEdit(t, root, base))
	}
	h.close()
	if out, e := testChanges(t, root, base, "diff", ids[0]); e != nil || !strings.Contains(out, "历史差异") || !strings.Contains(out, "+b") || strings.Contains(out, "+d") {
		t.Fatal("wrong historical diff", e)
	}
	if _, e := testChanges(t, root, base, "undo", ids[0]); !errors.Is(e, staleChange) {
		t.Fatal("skipped revisions", e)
	}
	for i := 2; i >= 0; i-- {
		if _, e := testChanges(t, root, base, "undo", ids[i]); e != nil {
			t.Fatal("undo", i, e)
		}
		if data, e := os.ReadFile(target); e != nil || string(data) != "abc"[i:i+1] {
			t.Fatal("wrong revision", i, e)
		}
	}
	last := latestEdit(t, root, base)
	if _, e := testChanges(t, root, base, "undo", last); e != nil {
		t.Fatal("redo", e)
	}
	if os.WriteFile(target+".other", []byte("b"), 0600) != nil || os.Rename(target+".other", target) != nil {
		t.Fatal("replace")
	}
	if _, e := testChanges(t, root, base, "undo", ids[0]); !errors.Is(e, staleChange) {
		t.Fatal("external identical replacement accepted", e)
	}
}

func TestRejectBrokenHistoryBeforeConnect(t *testing.T) {
	for _, mode := range []string{"orphan", "orphan-archive", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			root, base := t.TempDir(), t.TempDir()
			id := digest([]byte(root))
			dir := filepath.Join(base, id)
			db, e := ocihistory.Open(dir, id)
			if e != nil {
				t.Fatal(e)
			}
			orphan := snapshot{{fixtureID + "/subagents/agent-child.jsonl", []byte("{}\n"), 1}}
			raw, e := encode(orphan)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "orphan-archive" {
				raw, e = (catalog{Active: orphan, Archived: map[string]storedHead{"00001111-2222-3333-4444-555555555555": {strings.Repeat("a", 64), 1, 3}}}).marshal()
				if e != nil {
					t.Fatal(e)
				}
			}
			if _, e = db.Save("", raw); e != nil {
				t.Fatal(e)
			}
			db.Close()
			want := errOrphan
			state := filepath.Join(dir, ".state")
			if mode == "corrupt" {
				want = ocihistory.ErrCorrupt
				if os.WriteFile(state, []byte("invalid"), 0600) != nil {
					t.Fatal("fixture")
				}
			}
			before, _ := os.ReadFile(state)
			for _, o := range []options{{}, {cont: true}, {resume: fixtureID}} {
				if h, e := newHost(root, base, o); !errors.Is(e, want) {
					if h != nil {
						h.close()
					}
					t.Fatal("opened invalid state", e)
				}
			}
			if after, e := os.ReadFile(state); e != nil || !bytes.Equal(before, after) {
				t.Fatal("changed invalid state")
			}
		})
	}
}
