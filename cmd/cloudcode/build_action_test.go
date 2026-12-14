package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidBuildActionClosedList(t *testing.T) {
	valid := []string{"npm-test", "pnpm-test", "bun-test", "typecheck", "lint", "build", "simulators", "xcode-build:App", "xcode-build:My Scheme-1.0"}
	for _, action := range valid {
		if !validBuildAction(action) {
			t.Errorf("valid action rejected: %q", action)
		}
	}
	for _, action := range []string{"", "npm-test --unsafe", "sh -c id", "xcode-build:", "xcode-build:../App", "xcode-build:App/Debug", "xcode-build:App\nid", "npm-test;id"} {
		if validBuildAction(action) {
			t.Errorf("unsafe action accepted: %q", action)
		}
	}
}

func TestRunBuildActionSyntheticProject(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte("{\"scripts\":{\"test\":\"node -e \\\"process.stdout.write('synthetic-ok')\\\"\"}}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("DO_NOT_COPY=secret"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := runBuildAction(context.Background(), root, "npm-test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(result)
	if err != nil || strings.Contains(string(b), "synthetic-ok") || strings.Contains(string(b), "secret") {
		t.Fatalf("result leaked output: %v", result)
	}
	if !strings.Contains(string(b), "\"passed\":true") {
		t.Fatalf("unexpected result: %s", b)
	}
}

func TestBuildActionTimeoutAndRootMutation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte("{\"scripts\":{\"test\":\"node -e \\\"setTimeout(()=>{},120000)\\\"\"}}"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := runBuildAction(ctx, root, "npm-test"); err == nil {
		t.Fatal("timeout was accepted")
	}
	if _, err := runBuildAction(context.Background(), filepath.Join(root, "missing"), "npm-test"); err == nil {
		t.Fatal("missing project was accepted")
	}
}

func TestBuildDoesNotDropTestsOrLeaveGroup(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "package.json"), []byte("{\"scripts\":{\"test\":\"node start.js\"}}"), 0600); e != nil {
		t.Fatal(e)
	}
	test := filepath.Join(root, "token.test.js")
	if e := os.WriteFile(test, []byte("throw Error()"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "start.js"), []byte("require('node:child_process').spawn(process.execPath,['-e','setTimeout(()=>{},8000)'],{stdio:'ignore'}).unref()"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := runBuildAction(context.Background(), root, "npm-test"); e == nil {
		t.Fatal("test silently omitted")
	}
	if e := os.Remove(test); e != nil {
		t.Fatal(e)
	}
	if _, e := runBuildAction(context.Background(), root, "npm-test"); e == nil || !strings.Contains(e.Error(), "子进程") {
		t.Fatal("left process group", e)
	}
	if _, e := runBuildAction(context.Background(), root, "xcode-build:App"); e == nil {
		t.Fatal("native Xcode accepted from remote")
	}
}

func TestBuildCopyAllowsTokenSourcesAndExplicitConfigs(t *testing.T) {
	root := t.TempDir()
	dst := t.TempDir()
	files := map[string]string{
		"design-tokens.ts": "export const colors = {}\n",
		"tokenizer.ts":     "export function tokenize() { return [] }\n",
		".mocharc.json":    "{\"extension\":[\"ts\"]}\n",
		".babelrc":         "{\"presets\":[] }\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyBuildProject(root, dst); err != nil {
		t.Fatalf("safe source/config was rejected: %v", err)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(got) != want {
			t.Fatalf("copied %s = %q, %v; want %q", name, got, err, want)
		}
	}

	sensitive := filepath.Join(root, "token.test.js")
	if err := os.WriteFile(sensitive, []byte("throw Error()\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := copyBuildProject(root, t.TempDir()); err == nil {
		t.Fatal("token.test.js was silently accepted")
	}
}

func TestBuildInputSummaryDetectsSameMetadataContentChange(t *testing.T) {
	root, dst := t.TempDir(), t.TempDir()
	path := filepath.Join(root, "tokenizer.ts")
	if err := os.WriteFile(path, []byte("alpha\n"), 0600); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := copyBuildProjectSnapshot(root, dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("omega\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, beforeInfo.ModTime(), beforeInfo.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := snapshotBuildProject(root)
	if err != nil {
		t.Fatal(err)
	}
	if sameBuildInput(before, after) {
		t.Fatal("same-metadata content mutation was not detected")
	}
}

func TestParseTypeScriptDiagnosticReturnsOnlySafeLocation(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		code int
		line int
		col  int
	}{
		{"paren", "/private/unauthorized/project/a.ts(12,7): error TS2322: nope", 2322, 12, 7},
		{"colon", "/private/unauthorized/project/a.ts:3:4 - error TS7006: nope", 7006, 3, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, line, col, ok := parseTypeScriptDiagnostic([]byte(tc.text))
			if !ok || code != tc.code || line != tc.line || col != tc.col {
				t.Fatalf("parseTypeScriptDiagnostic() = %d,%d,%d,%v", code, line, col, ok)
			}
		})
	}
}
