package ocirpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type memFiles struct{ files map[string]string }

func (m *memFiles) List() []string {
	out := make([]string, 0, len(m.files))
	for n := range m.files {
		out = append(out, n)
	}
	return out
}
func (m *memFiles) Read(n string) (string, string, error) {
	v, ok := m.files[n]
	if !ok {
		return "", "", errors.New("missing")
	}
	return v, sha(v), nil
}
func (m *memFiles) Write(n, h, c string) (string, error) {
	old, ok := m.files[n]
	if h == "new" && ok {
		return "", errors.New("exists")
	}
	if h != "new" && (!ok || sha(old) != h) {
		return "", errors.New("stale")
	}
	m.files[n] = c
	return sha(c), nil
}

func req(id, method string, params any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	return string(b) + "\n"
}
func notif(method string, params any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	return string(b) + "\n"
}
func run(t *testing.T, input string, write bool, m *memFiles) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := Run(strings.NewReader(input), &out, m, write); err != nil {
		t.Fatal(err)
	}
	var got []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err, line)
		}
		got = append(got, v)
	}
	return got
}

func TestInitializeAndTools(t *testing.T) {
	m := &memFiles{files: map[string]string{"A.swift": "let x = 1"}}
	in := req("1", "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"}}) + notif("notifications/initialized", map[string]any{}) + req("2", "tools/list", map[string]any{}) + req("3", "tools/call", map[string]any{"name": "mac_list", "arguments": map[string]any{}}) + req("4", "tools/call", map[string]any{"name": "mac_read", "arguments": map[string]any{"path": "A.swift"}})
	g := run(t, in, false, m)
	if len(g) != 4 {
		t.Fatal(len(g))
	}
	if g[0]["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatal(g[0])
	}
	result := g[1]["result"].(map[string]any)
	if len(result["tools"].([]any)) != 4 {
		t.Fatal(result)
	}
	if g[2]["error"] != nil {
		t.Fatal(g[2])
	}
}

func TestWriteRequiresFlagAndSHA(t *testing.T) {
	m := &memFiles{files: map[string]string{"A": "old"}}
	base := req("1", "initialize", map[string]any{"protocolVersion": "2025-11-25"}) + notif("notifications/initialized", map[string]any{})
	no := base + req("2", "tools/call", map[string]any{"name": "mac_write", "arguments": map[string]any{"path": "A", "sha256": sha("old"), "content": "new"}})
	g := run(t, no, false, m)
	if g[1]["result"] == nil || !g[1]["result"].(map[string]any)["isError"].(bool) {
		t.Fatal(g)
	}
	yes := base + req("2", "tools/call", map[string]any{"name": "mac_write", "arguments": map[string]any{"path": "A", "sha256": sha("old"), "content": "new"}})
	g = run(t, yes, true, m)
	if g[1]["error"] != nil || m.files["A"] != "new" {
		t.Fatal(g, m.files)
	}
	stale := base + req("2", "tools/call", map[string]any{"name": "mac_write", "arguments": map[string]any{"path": "A", "sha256": sha("old"), "content": "bad"}})
	g = run(t, stale, true, m)
	if !g[1]["result"].(map[string]any)["isError"].(bool) || m.files["A"] != "new" {
		t.Fatal(g, m.files)
	}
}

func TestStrictProtocolAndDuplicateKeys(t *testing.T) {
	m := &memFiles{files: map[string]string{}}
	for _, in := range []string{`{"jsonrpc":"2.0","id":"1","method":"initialize","params":{"protocolVersion":"2025-11-25","protocolVersion":"2025-06-18"}}` + "\n", `{"jsonrpc":"2.0","id":"1","method":"initialize","params":{"protocolVersion":"2025-11-25"}}\n{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"mac_list","arguments":{"bad":1}}}\n`} {
		var out bytes.Buffer
		if err := Run(strings.NewReader(in), &out, m, false); err == nil {
			t.Fatal("accepted invalid input", out.String())
		}
	}
	var out bytes.Buffer
	if err := Run(strings.NewReader(`{"jsonrpc":"2.0","id":"1","method":"initialize","params":{"protocolVersion":"2025-11-25","extra":1}}`+"\n"), &out, m, false); err != nil || !strings.Contains(out.String(), "Invalid params") {
		t.Fatal(err, out.String())
	}
	if got := run(t, req("1", "ping", map[string]any{})+req("2", "initialize", map[string]any{"protocolVersion": "future"}), false, m); len(got) != 2 {
		t.Fatal(got)
	}
}

func TestLineLimit(t *testing.T) {
	m := &memFiles{files: map[string]string{}}
	long := fmt.Sprintf(`{"jsonrpc":"2.0","id":"1","method":"initialize","params":{"protocolVersion":"%s","x":"%s"}}`+"\n", protocolLatest, strings.Repeat("x", maxLine))
	var out bytes.Buffer
	if err := Run(strings.NewReader(long), &out, m, false); err == nil {
		t.Fatal("oversized line accepted")
	}
}

func TestOptionalEmptyArguments(t *testing.T) {
	m := &memFiles{files: map[string]string{"a": "b"}}
	if _, e := callTool(json.RawMessage(`{"name":"mac_list"}`), m, false); e != nil {
		t.Fatal(e)
	}
	if _, e := callTool(json.RawMessage(`{"name":"mac_read"}`), m, false); e == nil {
		t.Fatal("read accepted without path")
	}
}

func TestSessionImageAndLocalAction(t *testing.T) {
	m := &memFiles{files: map[string]string{}}
	var count int
	a := Actions{Image: []byte("sample"), Build: func() (any, error) { count++; return map[string]bool{"passed": true}, nil }}
	for _, s := range []string{`{"name":"mac_image"}`, `{"name":"mac_image","arguments":{}}`, `{"name":"mac_build"}`} {
		if _, e := sessionCall(json.RawMessage(s), m, true, false, a); e != nil {
			t.Fatal(e)
		}
		if _, e := sessionCall(json.RawMessage(s), m, true, false); e == nil {
			t.Fatal("missing grant")
		}
	}
	for _, s := range []string{`{"name":"mac_image","arguments":{"path":"x"}}`, `{"name":"mac_build","arguments":{"command":"x"}}`} {
		if _, e := sessionCall(json.RawMessage(s), m, true, false, a); e == nil {
			t.Fatal("unexpected arguments")
		}
	}
	if count != 1 {
		t.Fatal("build count", count)
	}
}
