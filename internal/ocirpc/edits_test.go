package ocirpc

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNarrowTools(t *testing.T) {
	s := &memFiles{map[string]string{"a": "aaa\r\n你好\nlast", "b": strings.Repeat(strings.Repeat("有", 57)+"found\n", 35)}}
	invoke := func(tool string, a map[string]any, write, ok bool) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"name": tool, "arguments": a})
		r, e := callTool(payload, s, write)
		if (e == nil && r["isError"] == false) != ok {
			t.Fatalf("wrong result for %s, expected %v", tool, ok)
		}
		if !ok {
			return ""
		}
		return r["content"].([]map[string]string)[0]["text"]
	}
	type obj = map[string]any
	before := sha(s.files["a"])
	out := invoke("mac_read", obj{"path": "a", "start_line": 2, "end_line": 3}, false, true)
	if !strings.Contains(out, `"content":"你好\nlast"`) || !strings.Contains(out, before) {
		t.Fatal(out)
	}
	for _, a := range []obj{{"path": "a", "start_line": 0}, {"path": "a", "start_line": 4}, {"path": "a", "start_line": 2, "end_line": 1}, {"path": "a", "start_line": nil}, {"path": "a", "offset": 1}} {
		invoke("mac_read", a, false, false)
	}
	out = invoke("mac_search", obj{"query": "found"}, false, true)
	if strings.Count(out, "excerpt") != 32 || !strings.Contains(out, `"truncated":true`) || strings.Contains(out, `\ufffd`) {
		t.Fatal("unbounded or corrupt")
	}
	for _, a := range []obj{{"query": ""}, {"query": "a", "path": "missing"}, {"query": "a", "regex": true}, {"query": "\n"}} {
		invoke("mac_search", a, true, false)
	}
	a := obj{"path": "a", "sha256": before, "old": "aa", "content": "new"}
	invoke("mac_edit", a, true, false)
	a["old"] = "你好"
	invoke("mac_edit", a, false, false)
	invoke("mac_edit", a, true, true)
	invoke("mac_edit", a, true, false)
	if s.files["a"] != "aaa\r\nnew\nlast" {
		t.Fatal("changed other bytes")
	}
}
