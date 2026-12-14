//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

// Build this test separately for Linux arm64 and run it in a fresh network
// namespace. Never start a production guest or read an actual project.
func TestRemotePeer(t *testing.T) {
	sock := os.Getenv("OCIC_TEST_SOCKET")
	n, e := strconv.Atoi(os.Getenv("OCIC_TEST_ROUND"))
	if sock == "" || e != nil || n < 1 || n > 4 || os.Getpid() != 1 || checkNS() != nil {
		t.Fatal("expected isolated test environment")
	}
	if n == 4 {
		testCheckOnMac(t, sock)
		return
	}
	if n == 3 {
		testLostControl(t, sock)
		return
	}
	if e := demoPeer(sock, n); e != nil {
		t.Fatal(e)
	}
}
func TestMacToIsolatedGuest(t *testing.T) {
	runner := os.Getenv("OCIC_TEST_RUNNER")
	if runner == "" {
		t.Fatal("need OCIC_TEST_RUNNER")
	}
	launch := func(sock string, n int) error {
		p := exec.Command("python3", runner, sock, strconv.Itoa(n))
		p.Stdout = os.Stdout
		p.Stderr = os.Stderr
		return p.Run()
	}
	if e := demo(launch); e != nil {
		t.Fatal(e)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if os.WriteFile(filepath.Join(root, ".gitignore"), []byte("skip.swift\n"), 0600) != nil || os.WriteFile(filepath.Join(root, "skip.swift"), []byte("never granted"), 0600) != nil {
		t.Fatal("ignore fixture")
	}
	source := filepath.Join(root, "Sample.swift")
	if os.WriteFile(source, []byte("let answer =\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	if os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>Local WebKit</h1>"), 0600) != nil {
		t.Fatal("fixture")
	}
	review := feedback{Files: []reviewFile{{"Sample.swift", digest([]byte("let answer =\n"))}}, Findings: []finding{}}
	reviewData, _ := json.Marshal(review)
	if os.WriteFile(filepath.Join(root, "review.json"), reviewData, 0600) != nil {
		t.Fatal("review fixture")
	}
	if os.WriteFile(filepath.Join(root, "test_sample.py"), []byte("import unittest\nclass Test(unittest.TestCase):\n def test_ok(self):self.assertEqual(1+1,2)\n"), 0600) != nil {
		t.Fatal("test fixture")
	}
	initGit := exec.Command("/Applications/Xcode.app/Contents/Developer/usr/bin/git", "init", "-q")
	initGit.Dir = root
	initGit.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if initGit.Run() != nil {
		t.Fatal("git fixture")
	}
	o, e := parse([]string{"--dev", "--peer-review", "review.json", "--test", "python"})
	if e != nil || o.resolve(root, t.TempDir()) != nil || len(o.files) != 3 {
		t.Fatal("tree")
	}
	base := t.TempDir()
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	if e = h.hostSession(context.Background(), func(sock string) error { return launch(sock, 4) }); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(source)
	if e != nil || string(b) != "let answer = 42\n" {
		t.Fatal("Mac file was not updated")
	}
	if b, e = os.ReadFile(filepath.Join(root, "Added.swift")); e != nil || string(b) != "let value = 7\n" {
		t.Fatal("Mac create missing")
	}
	h.close()
	db, e := ocihistory.Open(editDir(base, h.info.Project), editProject(h.info.Project))
	if e != nil {
		t.Fatal(e)
	}
	entries, _, e := readCheckpoints(db)
	db.Close()
	if e != nil || len(entries) != 2 {
		t.Fatal("cross-device edit count", len(entries), e)
	}
	var key string
	for _, r := range entries {
		if r.Change.Path == "Sample.swift" {
			key = r.ID
		}
	}
	if out, e := testChanges(t, root, base, "diff", key); e != nil || !strings.Contains(out, "+let answer = 42") {
		t.Fatal("cross-device diff", e)
	}
	if _, e := testChanges(t, root, base, "undo", key); e != nil {
		t.Fatal(e)
	}
	if b, e = os.ReadFile(source); e != nil || string(b) != "let answer =\n" {
		t.Fatal("wrong rollback")
	}
	if _, e := testChanges(t, root, base, "undo", latestEdit(t, root, base)); e != nil {
		t.Fatal(e)
	}
	if b, e = os.ReadFile(source); e != nil || string(b) != "let answer = 42\n" {
		t.Fatal("wrong redo")
	}
	t.Log("REMOTE_MAC_CHANGE diff, undo and redo verified")
}

func testCheckOnMac(t *testing.T, sock string) {
	d := t.TempDir()
	ch, e := begin(sock, d)
	if e != nil {
		t.Fatal(e)
	}
	defer ch.Close()
	c, e := dialRole(sock, "mac")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(42 * time.Second))
	tx, rx := json.NewEncoder(c), json.NewDecoder(c)
	type obj = map[string]any
	call := func(id int, method string, params obj) obj {
		t.Helper()
		if tx.Encode(obj{"id": id, "jsonrpc": "2.0", "method": method, "params": params}) != nil {
			t.Fatal("send")
		}
		var r struct {
			ID     int
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if rx.Decode(&r) != nil || r.ID != id || r.Result.IsError {
			t.Fatal("rejected", id)
		}
		if method == "initialize" {
			return nil
		}
		var result obj
		if len(r.Result.Content) != 1 || json.Unmarshal([]byte(r.Result.Content[0].Text), &result) != nil {
			t.Fatal("invalid response")
		}
		return result
	}
	call(1, "initialize", obj{"protocolVersion": "2025-11-25"})
	if tx.Encode(obj{"jsonrpc": "2.0", "method": "notifications/initialized"}) != nil {
		t.Fatal("initialize")
	}
	check := obj{"name": "mac_check", "arguments": obj{"path": "Sample.swift"}}
	opinion := call(7, "tools/call", obj{"name": "mac_peer_review", "arguments": obj{}})
	if files, ok := opinion["files"].([]any); !ok || len(files) != 1 {
		t.Fatal("Peer review")
	}
	t.Log("REMOTE_PEER matching review received")
	suite := call(8, "tools/call", obj{"name": "mac_test", "arguments": obj{}})
	if suite["passed"] != true || suite["tests"] != float64(1) {
		t.Fatal("Mac unit test")
	}
	git := call(9, "tools/call", obj{"name": "mac_git_status", "arguments": obj{}})
	if files, ok := git["files"].([]any); !ok || len(files) != 3 {
		t.Fatal("Mac Git")
	}
	t.Log("REMOTE_TEST_GIT isolated Python and scoped Git passed")
	before := call(2, "tools/call", check)
	if before["valid"] != false || before["format"] != "Swift" || before["line"] != float64(1) {
		t.Fatal("expected Swift syntax failure")
	}
	results := call(5, "tools/call", obj{"name": "mac_search", "arguments": obj{"query": "answer"}})
	if list, ok := results["matches"].([]any); !ok || len(list) != 1 {
		t.Fatal("search")
	}
	write := call(3, "tools/call", obj{"name": "mac_edit", "arguments": obj{"path": "Sample.swift", "sha256": before["sha256"], "old": "answer =", "content": "answer = 42"}})
	after := call(4, "tools/call", check)
	if after["valid"] != true || after["sha256"] != write["sha256"] || before["sha256"] == after["sha256"] {
		t.Fatal("expected successful syntax verification")
	}
	preview := call(6, "tools/call", obj{"name": "mac_preview", "arguments": obj{"path": "index.html"}})
	if views, ok := preview["views"].([]any); !ok || len(views) != 2 {
		t.Fatal("preview")
	}
	t.Log("REMOTE_WEBKIT search, edit, two viewport renders passed")
	grants := call(11, "tools/call", obj{"name": "mac_list", "arguments": obj{}})
	if grants["createSource"] == nil || grants["scope"] != "." || len(grants["files"].([]any)) != 3 {
		t.Fatal("missing development grant")
	}
	added := call(12, "tools/call", obj{"name": "mac_write", "arguments": obj{"path": "Added.swift", "sha256": "new", "content": "let value = 7\n"}})
	read := call(13, "tools/call", obj{"name": "mac_read", "arguments": obj{"path": "Added.swift"}})
	if added["sha256"] != digest([]byte("let value = 7\n")) || read["sha256"] != added["sha256"] {
		t.Fatal("development file not readable")
	}
	t.Log("REMOTE_DEV Mac source created and read back")
	if ch.update(d, true) != nil {
		t.Fatal("control ack")
	}
	t.Log("Mac Swift syntax failure, guarded write and re-check passed")
}

func testLostControl(t *testing.T, sock string) {
	d := t.TempDir()
	ch, e := begin(sock, d)
	if e != nil {
		t.Fatal(e)
	}
	defer ch.Close()
	c, e := dialRole(sock, "mac")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	if _, e = io.WriteString(c, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`+"\n"); e != nil {
		t.Fatal(e)
	}
	var reply struct{ ID int }
	if e = json.NewDecoder(c).Decode(&reply); e != nil || reply.ID != 1 {
		t.Fatal("live MCP required", e)
	}
	name := filepath.Join(d, "projects", ch.Project, fixtureID+".jsonl")
	b, e := os.ReadFile(name)
	if e != nil || string(b) != logData {
		t.Fatal("missing checkpoint")
	}
	if os.WriteFile(name, append(b, '{'), 0600) != nil || ch.update(d, false) != nil {
		t.Fatal("in-flight record killed session")
	}
	// Break just the state stream over the real SSH connection. File tooling
	// and the monitored process must stop without a final checkpoint ACK.
	if e = ch.Conn.(*net.UnixConn).CloseWrite(); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("/bin/sleep", "14")
	if e = monitor(ch, d, cmd, 100*time.Millisecond); e == nil || cmd.ProcessState == nil || cmd.ProcessState.Success() {
		t.Fatal("guest continued unexpectedly")
	}
	if n, e := c.Read(make([]byte, 1)); n != 0 || !errors.Is(e, io.EOF) {
		t.Fatal("Mac MCP did not close", e)
	}
	t.Log("partial sample skipped, control lost, child stopped, active MCP EOF")
}
