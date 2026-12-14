package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

func workpointFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte("package a\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.py"), []byte("print('before')\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return root, t.TempDir()
}

func loadWorkpointFixture(t *testing.T, root, base string) workpoint {
	t.Helper()
	id := digest([]byte(root))
	db, err := ocihistory.Open(workpointDir(base, id), workpointKey(id))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, _, err := loadWorkpoints(db)
	if err != nil || len(state) != 1 {
		t.Fatalf("load checkpoint: %v, %d", err, len(state))
	}
	return state[0]
}

func TestWorkpointLifecyclePreviewAndRestore(t *testing.T) {
	root, base := workpointFixture(t)
	if err := workpointCommand(root, base, []string{"checkpoint", "--file", "a.go", "--file", "b.py"}); err != nil {
		t.Fatal(err)
	}
	point := loadWorkpointFixture(t, root, base)
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte("package changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := workpointCommand(root, base, []string{"restore", point.ID}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "a.go")); string(got) != "package changed\n" {
		t.Fatal("preview changed a file")
	}
	if err := workpointCommand(root, base, []string{"restore", point.ID, "--apply"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "a.go")); string(got) != "package a\n" {
		t.Fatal("restore did not recover a.go")
	}
	if got, _ := os.ReadFile(filepath.Join(root, "b.py")); string(got) != "print('before')\n" {
		t.Fatal("restore changed an unchanged file")
	}
	if present, err := ocihistory.HasState(editDir(base, digest([]byte(root)))); err != nil || !present {
		t.Fatalf("write-before backup missing: %v %t", err, present)
	}
}

func TestWorkpointRejectsSensitiveAndTraversal(t *testing.T) {
	root, base := workpointFixture(t)
	if err := os.WriteFile(filepath.Join(root, "token.txt"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := workpointCommand(root, base, []string{"checkpoint", "--file", "../outside.go"}); err == nil {
		t.Fatal("accepted traversal")
	}
	if err := workpointCommand(root, base, []string{"checkpoint", "--file", "token.txt"}); err == nil {
		t.Fatal("accepted sensitive file")
	}
}

func TestWorkpointRejectsBadRestoreFlags(t *testing.T) {
	root, base := workpointFixture(t)
	for _, args := range [][]string{
		{"checkpoint"},
		{"restore", "not-an-id"},
		{"restore", "0000000000000000", "--apply", "extra"},
		{"checkpoints", "--file", "a.go"},
	} {
		if err := workpointCommand(root, base, args); err == nil {
			t.Fatalf("accepted invalid args: %v", args)
		}
	}
}

func TestWorkpointRecreateAndPreflight(t *testing.T) {
	root, base := workpointFixture(t)
	file := filepath.Join(root, "src", "b.go")
	if e := os.Mkdir(filepath.Dir(file), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(file, []byte("package b"), 0600); e != nil {
		t.Fatal(e)
	}
	point, e := captureWorkpoint(root, []string{"a.go", "src/b.go"})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Dir(file)); e != nil {
		t.Fatal(e)
	}
	if e = previewWorkpoint(root, point); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Dir(file)); !os.IsNotExist(e) {
		t.Fatal("preview created path")
	}
	if e = applyWorkpoint(root, base, digest([]byte(root)), point); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(file); e != nil || string(b) != "package b" {
		t.Fatal("missing restore", e)
	}
	first := filepath.Join(root, "a.go")
	if e = os.WriteFile(first, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, []byte{0}, 0600); e != nil {
		t.Fatal(e)
	}
	if e = applyWorkpoint(root, base, digest([]byte(root)), point); e == nil {
		t.Fatal("binary must fail")
	}
	if b, _ := os.ReadFile(first); string(b) != "changed" {
		t.Fatal("partial write before failed preflight")
	}
}

func TestRecreateExplicitDocument(t *testing.T) {
	root, base := workpointFixture(t)
	file := filepath.Join(root, "docs", "README.md")
	if e := os.Mkdir(filepath.Dir(file), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(file, []byte("readme"), 0600); e != nil {
		t.Fatal(e)
	}
	point, e := captureWorkpoint(root, []string{"docs/README.md"})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Dir(file)); e != nil {
		t.Fatal(e)
	}
	if e = applyWorkpoint(root, base, digest([]byte(root)), point); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(file); e != nil || string(b) != "readme" {
		t.Fatal(e)
	}
}

func TestWorkpointBatchRecoveryPreservesTargetAndLargePreimage(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	const fileCount = 41
	const size = 100 << 10
	paths := make([]string, 0, fileCount)
	before := strings.Repeat("a", size)
	after := strings.Repeat("b", size)
	for i := 0; i < fileCount; i++ {
		name := filepath.Join(root, "batch-"+string(rune('a'+i/26))+string(rune('a'+i%26))+".go")
		rel, err := filepath.Rel(root, name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte(before), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, rel)
	}
	point, err := captureWorkpoint(root, paths)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveWorkpoint(base, digest([]byte(root)), point); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if err = os.WriteFile(filepath.Join(root, path), []byte(after), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = applyWorkpoint(root, base, digest([]byte(root)), point); err != nil {
		t.Fatal(err)
	}

	state := loadWorkpointFixture(t, root, base)
	if state.ID != point.ID {
		t.Fatalf("target workpoint was evicted: got %s want %s", state.ID, point.ID)
	}
	recoveryRoot := filepath.Join(base, digest([]byte(root)), "restore-recovery-v1")
	entries, err := os.ReadDir(recoveryRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("recovery set missing: %v, %d", err, len(entries))
	}
	recovery, ok, err := loadRecovery(base, digest([]byte(root)), entries[0].Name())
	if err != nil || !ok || len(recovery.Files) != fileCount {
		t.Fatalf("incomplete recovery set: %v, %t, %d", err, ok, len(recovery.Files))
	}
	for _, file := range recovery.Files {
		if file.Content != after || file.SHA != digest([]byte(after)) {
			t.Fatalf("recovery preimage lost for %s", file.Path)
		}
	}
	if err = applyWorkpoint(root, base, digest([]byte(root)), recovery); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		body, err := os.ReadFile(filepath.Join(root, path))
		if err != nil || string(body) != after {
			t.Fatalf("recovery restore failed for %s: %v", path, err)
		}
	}
}

func TestWorkpointBatchRecoveryRefusesOversizeBeforeWrite(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	const fileCount = 33
	paths := make([]string, 0, fileCount)
	for i := 0; i < fileCount; i++ {
		name := filepath.Join(root, "oversize-"+string(rune('a'+i/26))+string(rune('a'+i%26))+".go")
		rel, err := filepath.Rel(root, name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte("small"), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, rel)
	}
	point, err := captureWorkpoint(root, paths)
	if err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("z", 256<<10)
	for _, path := range paths {
		if err = os.WriteFile(filepath.Join(root, path), []byte(large), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = applyWorkpoint(root, base, digest([]byte(root)), point); err == nil {
		t.Fatal("oversize recovery was accepted")
	}
	body, err := os.ReadFile(filepath.Join(root, paths[0]))
	if err != nil || string(body) != large {
		t.Fatalf("oversize refusal wrote before snapshot: %v", err)
	}
	if _, err = os.Stat(filepath.Join(base, digest([]byte(root)), "restore-recovery-v1")); !os.IsNotExist(err) {
		t.Fatalf("oversize refusal left recovery state: %v", err)
	}
}

func TestWorkpointBatchRecoveryHandles128Files(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	const fileCount = 128
	const size = 40 << 10
	paths := make([]string, 0, fileCount)
	before := strings.Repeat("c", size)
	after := strings.Repeat("d", size)
	for i := 0; i < fileCount; i++ {
		name := filepath.Join(root, "limit-"+string(rune('a'+i/26))+string(rune('a'+i%26))+".go")
		rel, err := filepath.Rel(root, name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte(before), 0600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, rel)
	}
	point, err := captureWorkpoint(root, paths)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveWorkpoint(base, digest([]byte(root)), point); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if err = os.WriteFile(filepath.Join(root, path), []byte(after), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = applyWorkpoint(root, base, digest([]byte(root)), point); err != nil {
		t.Fatal(err)
	}
	recoveryRoot := filepath.Join(base, digest([]byte(root)), "restore-recovery-v1")
	entries, err := os.ReadDir(recoveryRoot)
	if err != nil || len(entries) != 1 {
		t.Fatalf("128-file recovery set missing: %v, %d", err, len(entries))
	}
	recovery, ok, err := loadRecovery(base, digest([]byte(root)), entries[0].Name())
	if err != nil || !ok || len(recovery.Files) != fileCount {
		t.Fatalf("128-file recovery set incomplete: %v, %t, %d", err, ok, len(recovery.Files))
	}
}
