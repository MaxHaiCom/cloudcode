package ocirpc

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSyntaxParsers(t *testing.T) {
	for _, tc := range []struct{ path, good, bad string }{
		{"A.json", "{\"id\":12}", "{\"id\":}"},
		{"A.go", "package x\nvar a = 1", "package x\nvar ="},
		{"A.py", "import sys\nsys.exit(42)", "def test(:\n"},
		{"A.js", "export const a = 1; process.exit(42)", "export const a = ;"},
		{"A.cjs", "process.exit(42)", "const a = ;"},
		{"A.swift", "fatalError(\"not executed\")", "let x = \n"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			if runtime.GOOS != "darwin" && tc.path != "A.json" && tc.path != "A.go" {
				t.Skip("Mac integration")
			}
			m := &memFiles{files: map[string]string{tc.path: tc.good}}
			out, e := Check(context.Background(), m, tc.path)
			if e != nil || !out.Valid || out.SHA != sha(tc.good) {
				t.Fatal("valid parser input", out, e)
			}
			m.files[tc.path] = tc.bad
			out, e = Check(context.Background(), m, tc.path)
			if e != nil || out.Valid || out.Line <= 0 || out.SHA != sha(tc.bad) {
				t.Fatal("malformed input", out, e)
			}
		})
	}
}

func TestCheckDoesNotRunSource(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mac integration")
	}
	d := t.TempDir()
	marker := filepath.Join(d, "forbidden")
	src := "from pathlib import Path\nPath('" + marker + "').touch()\n"
	m := &memFiles{files: map[string]string{"safe.py": src, "script.sh": "echo no", "bad.json": "{\\\"NEVER_EMIT\\\": bad}"}}
	result, e := Check(context.Background(), m, "safe.py")
	if e != nil || !result.Valid {
		t.Fatal(e)
	}
	if _, e = os.Lstat(marker); !os.IsNotExist(e) {
		t.Fatal("project code executed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = Check(ctx, m, "safe.py"); e == nil {
		t.Fatal("cancelled run")
	}
	for _, args := range []string{`{"path":"script.sh"}`, `{"path":"none.py"}`, `{"path":"safe.py","args":"-c"}`, `{"path":"safe.py","path":"none.py"}`} {
		if _, e := callTool(json.RawMessage(`{"name":"mac_check","arguments":`+args+"}"), m, false); e == nil {
			t.Fatal("unapproved operation")
		}
	}
	r, e := callTool(json.RawMessage(`{"name":"mac_check","arguments":{"path":"bad.json"}}`), m, false)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "NEVER_EMIT") || !strings.Contains(string(b), `\"valid\":false`) {
		t.Fatal("invalid report")
	}
}
