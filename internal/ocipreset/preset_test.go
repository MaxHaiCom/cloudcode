package ocipreset

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testProject = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validPreset() Preset {
	return Preset{Files: []string{"src/main.go", "README.md", "src/write.go"}, Writable: []string{"src/write.go"}, Rules: "CLAUDE.md"}
}
func privateTemp(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSaveLoadListAndImmutable(t *testing.T) {
	base := privateTemp(t)
	p := validPreset()
	if err := Save(base, testProject, "default", p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(base, testProject, "default")
	if err != nil || len(got.Files) != 3 || len(got.Writable) != 1 || got.Rules != p.Rules {
		t.Fatalf("load = %#v %v", got, err)
	}
	if err := Save(base, testProject, "default", p); !errors.Is(err, ErrExists) {
		t.Fatalf("overwrite = %v", err)
	}
	names, err := List(base, testProject)
	if err != nil || len(names) != 1 || names[0] != "default" {
		t.Fatalf("list = %#v %v", names, err)
	}
	raw, err := os.ReadFile(filepath.Join(base, testProject, "presets", "default.json"))
	if err != nil || !strings.Contains(string(raw), "src/main.go") {
		t.Fatal("published file missing")
	}
}

func TestValidationAndNoCreation(t *testing.T) {
	base := filepath.Join(privateTemp(t), "not-created")
	if names, err := List(base, testProject); err != nil || len(names) != 0 {
		t.Fatalf("list missing = %#v %v", names, err)
	}
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Fatalf("list created base: %v", err)
	}
	bad := []Preset{
		{Files: []string{"x"}, Writable: []string{"y"}},
		{Files: []string{"x", "x"}},
		{Files: []string{"../x"}},
		{Files: []string{".env"}},
		{Files: []string{"x"}, Rules: "../CLAUDE.md"},
		{Files: []string{"x"}, Rules: "/tmp/rules"},
	}
	for _, p := range bad {
		if err := Save(privateTemp(t), testProject, "safe", p); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %#v: %v", p, err)
		}
	}
	for _, name := range []string{"", "A", "-bad", "bad.name", strings.Repeat("a", 33)} {
		if err := Save(privateTemp(t), testProject, name, validPreset()); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted name %q: %v", name, err)
		}
	}
}

func TestStrictTamperAndLinks(t *testing.T) {
	base := privateTemp(t)
	if err := Save(base, testProject, "safe", validPreset()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, testProject, "presets", "safe.json")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"files":["x"],"files":["y"],"writable":[]}`,
		`{"files":["x"],"writable":[],"extra":1}`,
		`{"files":["x"],"writable":[]}`,
		"not-json",
	} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(base, testProject, "safe"); !errors.Is(err, ErrCorrupt) {
			t.Errorf("accepted tamper %q: %v", bad, err)
		}
	}
	if err := os.WriteFile(path, good, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(base, testProject, "safe"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("symlink load = %v", err)
	}
}

func TestPrivateModesAndPathAlias(t *testing.T) {
	base := privateTemp(t)
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Save(base, testProject, "one", validPreset()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(base, testProject), filepath.Join(base, testProject, "presets"), filepath.Join(base, testProject, "presets", "one.json")} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0700)
		if info.Mode().IsRegular() {
			want = 0600
		}
		if info.Mode().Perm() != want || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("%s mode=%o", path, info.Mode().Perm())
		}
	}
}
