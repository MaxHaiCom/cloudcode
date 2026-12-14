package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
)

func saveSessionFixture(t *testing.T, base, project, uuid string, row sessionGrantRecord) {
	t.Helper()
	db, err := ocihistory.Open(sessionGrantDir(base, project, uuid), sessionGrantKey(project, uuid))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Save("", b); err != nil {
		t.Fatal(err)
	}
}

func TestResumeGrantExactUUIDAndMissing(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	project := digest([]byte(root))
	one, two := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	row := sessionGrantRecord{UUID: one, Grant: grantRecord{At: 1, Read: []string{"src/a.go"}}}
	saveSessionFixture(t, base, project, one, row)
	if err := checkResumeGrant(base, project, two, options{resume: two, files: []string{"src/a.go"}}, false); !errors.Is(err, errGrantMissing) {
		t.Fatalf("missing UUID: %v", err)
	}
	if err := checkResumeGrant(base, project, two, options{resume: two, files: []string{"src/a.go"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := checkResumeGrant(base, project, one, options{resume: one, files: []string{"src/b.go"}}, false); !errors.Is(err, errGrantExpansion) {
		t.Fatalf("wrong scope: %v", err)
	}
}

func TestResumeGrantReadOnlyAndWrite(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	project := digest([]byte(root))
	uuid := "33333333-3333-4333-8333-333333333333"
	saveSessionFixture(t, base, project, uuid, sessionGrantRecord{UUID: uuid, Grant: grantRecord{At: 1, Read: []string{"src/a.go"}, Write: []string{"src/b.go"}}})
	if err := checkResumeGrant(base, project, uuid, options{resume: uuid, dev: true, readOnly: true, files: []string{"src/a.go"}}, false); err != nil {
		t.Fatalf("read-only expanded create: %v", err)
	}
	if err := checkResumeGrant(base, project, uuid, options{resume: uuid, files: []string{"src/a.go"}, edit: []string{"src/b.go"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := checkResumeGrant(base, project, uuid, options{resume: uuid, files: []string{"src/a.go"}, edit: []string{"src/c.go"}}, false); !errors.Is(err, errGrantExpansion) {
		t.Fatalf("write expansion: %v", err)
	}
	for _, o := range []options{{resume: uuid, files: []string{"src/a.go"}, dev: true}, {resume: uuid, files: []string{"src/a.go"}, local: ocilocal.Plan{Language: "go"}}} {
		if err := checkResumeGrant(base, project, uuid, o, false); !errors.Is(err, errGrantExpansion) {
			t.Fatalf("feature expansion: %v", err)
		}
	}
}

func TestResumeGrantRejectsCorruptAndSaves(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	project := digest([]byte(root))
	uuid := "44444444-4444-4444-8444-444444444444"
	dir := sessionGrantDir(base, project, uuid)
	db, err := ocihistory.Open(dir, sessionGrantKey(project, uuid))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Save("", []byte("corrupt")); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err = checkResumeGrant(base, project, uuid, options{resume: uuid}, true); !errors.Is(err, errGrants) {
		t.Fatalf("corrupt record: %v", err)
	}
	if err = saveSessionGrant(base, project, uuid, options{files: []string{"src/a.go"}}); !errors.Is(err, errGrants) {
		t.Fatalf("overwrite corrupt record: %v", err)
	}
	fresh := "55555555-5555-4555-8555-555555555555"
	if err = saveSessionGrant(base, project, fresh, options{files: []string{"src/a.go"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(sessionGrantDir(base, project, fresh)); err != nil {
		t.Fatal(err)
	}
}

func TestResumeGrantScopes(t *testing.T) {
	if scopeExpands(".", "src") || !scopeExpands("src", ".") || scopeExpands("src", "src/ui") || !scopeExpands("src", "tests") {
		t.Fatal("unexpected scope comparison")
	}
}

func TestLiveGrantAfterCreateMoveAndReduction(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	sid := "11111111-1111-4111-8111-111111111111"
	id := digest([]byte(root))
	o := options{dev: true, scope: ".", fileOps: true, grantCheck: true, extraGrant: "cap1,cap2"}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	if e = h.bindGrants(snapshot{{Name: sid + ".jsonl"}}, true); e != nil {
		t.Fatal(e)
	}
	durable := durableStore{liveStore{context.Background(), h.files, h.writable}, h}
	sum, e := durable.Write("src/app.go", "new", "package app")
	if e != nil {
		t.Fatal(e)
	}

	o.resume = sid
	o.files = []string{"src/app.go"}
	o.edit = o.files
	if e = checkResumeGrant(base, id, sid, o, false); e != nil {
		t.Fatal(e)
	}
	if e = h.move(context.Background(), "src/app.go", "src/new.go", sum); e != nil {
		t.Fatal(e)
	}

	if e = checkResumeGrant(base, id, sid, o, false); !errors.Is(e, errGrantExpansion) {
		t.Fatal("old path still authorized")
	}
	o.files = []string{"src/new.go"}
	o.edit = o.files
	o.extraGrant = "cap2"
	if e = checkResumeGrant(base, id, sid, o, false); e != nil {
		t.Fatal(e)
	}
	o.extraGrant = "new"
	if e = checkResumeGrant(base, id, sid, o, false); !errors.Is(e, errGrantExpansion) {
		t.Fatal("new capability")
	}
}

func TestResumeShortcutIntersection(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	for _, name := range []string{"go.mod", "old.go", "later.go"} {
		if e := os.WriteFile(root+"/"+name, []byte("module sample"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	sid := "11111111-1111-4111-8111-111111111111"
	id := digest([]byte(root))
	prior := options{dev: true, scope: ".", files: []string{"old.go"}, readOnly: true, fileOps: false}
	if e := saveSessionGrant(base, id, sid, prior); e != nil {
		t.Fatal(e)
	}
	o := options{dev: true, resume: sid}
	if e := o.resumeFiles(root, base); e != nil {
		t.Fatal(e)
	}
	if !o.readOnly || len(o.files) != 1 || o.files[0] != "old.go" || len(o.edit) != 0 || o.preview || o.local.Git || o.fileOps {
		t.Fatalf("bad shortcut %#v", o)
	}
	if e := checkResumeGrant(base, id, sid, o, false); e != nil {
		t.Fatal(e)
	}
}

func TestResumeShortcutLocksProjectBeforeGrant(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	sid := "66666666-6666-4666-8666-666666666666"
	project := digest([]byte(root))
	saveSessionFixture(t, base, project, sid, sessionGrantRecord{UUID: sid, Grant: grantRecord{At: 1, Read: []string{"old.go"}}})
	projectDB, err := ocihistory.Open(filepath.Join(base, project), project)
	if err != nil {
		t.Fatal(err)
	}
	defer projectDB.Close()

	o := options{dev: true, resume: sid}
	if err = o.resumeFiles(root, base); !errors.Is(err, ocihistory.ErrConflict) {
		t.Fatalf("resume did not honor project lock: %v", err)
	}
	// The failed resume must not have taken the access-v2 lock first.
	grantDB, err := ocihistory.Open(sessionGrantDir(base, project, sid), sessionGrantKey(project, sid))
	if err != nil {
		t.Fatal(err)
	}
	grantDB.Close()
}

func restoredHistory(t *testing.T, root, base, sid string) {
	t.Helper()
	id := digest([]byte(root))
	db, err := ocihistory.Open(filepath.Join(base, id), id)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, err := encode(snapshot{{sid + ".jsonl", []byte(logData), 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Save("", raw); err != nil {
		t.Fatal(err)
	}
}
func TestRestoredBindPersistsBeforeAccess(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	sid := fixtureID
	restoredHistory(t, root, base, sid)
	if err := os.WriteFile(filepath.Join(root, "new.go"), []byte("package x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o := options{dev: true, resume: sid, confirmGrants: true, grantCheck: true}
	if err := o.resolve(root, base); err != nil {
		t.Fatal(err)
	}
	h, err := newHost(root, base, o)
	if err != nil {
		t.Fatal(err)
	}
	err = h.hostSession(context.Background(), func(sock string) error {
		ch, e := begin(sock, t.TempDir())
		if e != nil {
			return e
		}
		defer ch.Close()
		second := options{dev: true, resume: sid}
		if !errors.Is(second.resumeFiles(root, base), ocihistory.ErrConflict) {
			return invalid
		}
		d := durableStore{liveStore{context.Background(), h.files, h.writable}, h}
		_, e = d.Write("new.go", digest([]byte("package x\n")), "package y\n")
		return e
	})
	h.close()
	if !errors.Is(err, errUnconfirmed) {
		t.Fatal(err)
	}
	next := options{dev: true, resume: sid}
	if e := next.resumeFiles(root, base); e != nil || !next.rights()["new.go"] {
		t.Fatal("confirmed edit not resumable", e)
	}
}

func TestRestoredBindFailureClosesAccess(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	sid := "88888888-8888-4888-8888-888888888888"
	restoredHistory(t, root, base, sid)
	if err := os.WriteFile(filepath.Join(root, "valid.go"), []byte("package valid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := newHost(root, base, options{resume: sid, files: []string{"valid.go"}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	h.persistGrant = func(string) error { return errGrants }
	if err = h.bindGrants(snapshot{{Name: sid + ".jsonl"}}, false); !errors.Is(err, errGrants) || len(h.grantIDs) != 0 {
		t.Fatalf("failed restored bind remained open: err=%v ids=%v", err, h.grantIDs)
	}
	if _, _, err = h.files.Read("valid.go"); err == nil {
		t.Fatal("failed restored bind left file access open")
	}
}

func TestFirstMutationAwaitsDurableSession(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	o := options{dev: true, scope: ".", grantCheck: true}
	sid := "11111111-1111-4111-8111-111111111111"
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	if e = h.bindGrants(nil, false); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	early := durableStore{liveStore{ctx, h.files, h.writable}, h}
	written := make(chan error, 1)
	go func() { _, e := early.Write("x.go", "new", "package x"); written <- e }()
	time.Sleep(120 * time.Millisecond)
	cancel()
	if e := <-written; e == nil {
		t.Fatal("early write accepted")
	}
	if _, e = os.Stat(root + "/x.go"); !os.IsNotExist(e) {
		t.Fatal("changed before first grant")
	}
	live := durableStore{liveStore{context.Background(), h.files, h.writable}, h}
	go func() { _, e := live.Write("x.go", "new", "package x"); written <- e }()
	time.Sleep(120 * time.Millisecond)
	if e = h.bindGrants(snapshot{{Name: sid + ".jsonl"}}, true); e != nil {
		t.Fatal(e)
	}
	if e = <-written; e != nil {
		t.Fatal(e)
	}
	prior, _, e := previousGrant(base, digest([]byte(root)), sid)
	if e != nil || len(prior.Write) != 1 || prior.Write[0] != "x.go" {
		t.Fatal("grant not saved before receipt", e)
	}
	h.persistGrant = func(string) error { return errGrants }
	if e = h.bindGrants(snapshot{{Name: sid + ".jsonl"}}, true); e == nil || len(h.grantIDs) > 0 {
		t.Fatal("failed bind left live grant")
	}
	if _, _, e = h.files.Read("x.go"); e == nil {
		t.Fatal("failed bind did not close access")
	}
}

func TestFirstMutationTimeoutNoWrite(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	h, e := newHost(root, base, options{dev: true, grantCheck: true})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	live := durableStore{liveStore{context.Background(), h.files, h.writable}, h}
	if _, e = live.Write("early.go", "new", "package early"); !errors.Is(e, ocifiles.ErrGrantPending) {
		t.Fatal(e)
	}
	if _, e = os.Stat(root + "/early.go"); !os.IsNotExist(e) {
		t.Fatal("file created during timeout")
	}
}

// Exercise the real local control and MCP sockets. No final history frame
// follows the move. A successful MCP response must be sufficient to reopen.
func TestMCPMoveThenImmediateDisconnect(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	if e := os.WriteFile(root+"/go.mod", []byte("module example"), 0600); e != nil {
		t.Fatal(e)
	}
	o := options{dev: true, fileOps: true, grantCheck: true}
	if e := o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	e = h.hostSession(context.Background(), func(sock string) error {
		state, e := dialRole(sock, "state-v2")
		if e != nil {
			return e
		}
		defer state.Close()
		if _, e = readFrame(state, 256<<10); e != nil {
			return e
		}
		if _, e = readFrame(state, maxFrame); e != nil {
			return e
		}
		diff, e := changes(nil, snapshot{{fixtureID + ".jsonl", []byte(logData), 1}})
		if e != nil || sendFrame(state, []byte("append")) != nil || sendFrame(state, diff) != nil {
			return invalid
		}
		if ack, e := readFrame(state, 64); e != nil || len(ack) != 64 {
			return invalid
		}
		c, e := dialRole(sock, "mac")
		if e != nil {
			return e
		}
		defer c.Close()
		tx, rx := json.NewEncoder(c), json.NewDecoder(c)
		type obj = map[string]any
		call := func(n int, method string, params obj) error {
			if e := tx.Encode(obj{"jsonrpc": "2.0", "id": n, "method": method, "params": params}); e != nil {
				return e
			}
			var res struct {
				ID     int
				Result *struct{ IsError bool }
			}
			if e := rx.Decode(&res); e != nil {
				return e
			}
			if res.ID != n || res.Result == nil || res.Result.IsError {
				return errors.New("unexpected MCP result for " + method)
			}
			return nil
		}
		if e = call(1, "initialize", obj{"protocolVersion": "2025-11-25"}); e != nil {
			return e
		}
		if e = tx.Encode(obj{"jsonrpc": "2.0", "method": "notifications/initialized"}); e != nil {
			return e
		}
		if e = call(2, "tools/call", obj{"name": "mac_write", "arguments": obj{"path": "src/a.go", "sha256": "new", "content": "package a"}}); e != nil {
			return e
		}
		return call(3, "tools/call", obj{"name": "mac_move", "arguments": obj{"path": "src/a.go", "to": "src/b.go", "sha256": digest([]byte("package a"))}})
	})
	h.close()
	if !errors.Is(e, errUnconfirmed) {
		t.Fatal("expected unconfirmed transport", e)
	}
	again := options{dev: true, grantCheck: true, fileOps: true, resume: fixtureID}
	if e = again.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	restored, e := newHost(root, base, again)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.close()
	if body, _, e := restored.files.Read("src/b.go"); e != nil || body != "package a" {
		t.Fatal("lost move", e)
	}
	if _, _, e = restored.files.Read("src/a.go"); e == nil {
		t.Fatal("old path remained")
	}
}
