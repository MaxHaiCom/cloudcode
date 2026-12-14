package ocifiles

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverKeepsSourceFilesWhoseNamesContainConfigWords(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"SettingsPage.tsx",
		"src/ConfigurationView.swift",
		"src/RuntimeSettings.js",
		"config.ts",
		"app.config.js",
		"settings.js",
		"secrets.ts",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("export const value = 1;\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Sensitive directory names remain excluded even when they contain source files.
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "runtime.ts"), []byte("export const value = 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := DiscoverScope(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool, len(got))
	for _, name := range got {
		seen[name] = true
	}
	for _, name := range []string{"SettingsPage.tsx", "src/ConfigurationView.swift", "src/RuntimeSettings.js"} {
		if !seen[name] {
			t.Errorf("source file %q was omitted from discovery: %v", name, got)
		}
	}
	for _, name := range []string{"config.ts", "app.config.js", "settings.js", "secrets.ts"} {
		if seen[name] {
			t.Errorf("sensitive configuration file was discovered: %v", got)
		}
	}
	if seen["config/runtime.ts"] {
		t.Errorf("sensitive config directory was discovered: %v", got)
	}
}
