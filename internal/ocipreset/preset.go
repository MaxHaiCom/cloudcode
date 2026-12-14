// Package ocipreset stores explicitly approved Mac file grants.
//
// A preset is local metadata. It never reads the files it names and it never
// carries credentials, file contents, or executable commands.
package ocipreset

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

const maxJSONSize = 128 << 10

var (
	ErrInvalid  = errors.New("invalid preset")
	ErrExists   = errors.New("preset already exists")
	ErrNotFound = errors.New("preset not found")
	ErrCorrupt  = errors.New("preset is corrupt")
)

var (
	projectPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	namePattern    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// Preset describes the files that may be exposed to one Claude session.
// Files are read-only unless also listed in Writable.
type Preset struct {
	Files    []string `json:"files"`
	Writable []string `json:"writable"`
	Rules    string   `json:"rules,omitempty"`
}

type diskPreset struct {
	Files    []string `json:"files"`
	Writable []string `json:"writable"`
	Rules    string   `json:"rules,omitempty"`
}

// Save publishes a new preset atomically. Existing presets are immutable.
func Save(base, projectID, name string, p Preset) error {
	if err := validProject(projectID); err != nil {
		return err
	}
	if err := validName(name); err != nil {
		return err
	}
	normal, err := normalize(p)
	if err != nil {
		return err
	}
	root, err := baseDir(base, true)
	if err != nil {
		return err
	}
	project, err := privateDir(filepath.Join(root, projectID), true)
	if err != nil {
		return err
	}
	presets, err := privateDir(filepath.Join(project, "presets"), true)
	if err != nil {
		return err
	}
	target := filepath.Join(presets, name+".json")
	if err := rejectPathLink(target); err != nil {
		return err
	}
	// The temporary and final names share a directory. link(2) gives a
	// no-replace publication on both Darwin and Linux.
	tmp, err := os.CreateTemp(presets, ".preset-")
	if err != nil {
		return ErrInvalid
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return ErrInvalid
	}
	b, err := json.Marshal(diskPreset(normal))
	if err != nil || len(b) > maxJSONSize {
		_ = tmp.Close()
		return ErrInvalid
	}
	if _, err := tmp.Write(b); err != nil || tmp.Sync() != nil || tmp.Close() != nil {
		_ = tmp.Close()
		return ErrInvalid
	}
	if err := samePrivateDir(presets); err != nil {
		return err
	}
	if err := os.Link(tmpName, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return ErrInvalid
	}
	if err := syncDir(presets); err != nil {
		// Keep the published file. A successful link is durable only after the
		// directory sync, and callers must treat a sync failure as indeterminate.
		return ErrInvalid
	}
	return nil
}

// Load reads and validates one preset without touching any project files.
func Load(base, projectID, name string) (Preset, error) {
	if err := validProject(projectID); err != nil {
		return Preset{}, err
	}
	if err := validName(name); err != nil {
		return Preset{}, err
	}
	root, err := baseDir(base, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Preset{}, ErrNotFound
		}
		return Preset{}, err
	}
	project, err := privateDir(filepath.Join(root, projectID), false)
	if err != nil {
		return Preset{}, err
	}
	presets, err := privateDir(filepath.Join(project, "presets"), false)
	if err != nil {
		return Preset{}, err
	}
	path := filepath.Join(presets, name+".json")
	f, err := openPrivate(path)
	if errors.Is(err, os.ErrNotExist) {
		return Preset{}, ErrNotFound
	}
	if err != nil {
		return Preset{}, ErrCorrupt
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxJSONSize+1))
	if err != nil || len(b) > maxJSONSize {
		return Preset{}, ErrCorrupt
	}
	if err := strictJSON(b); err != nil {
		return Preset{}, ErrCorrupt
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil || raw == nil {
		return Preset{}, ErrCorrupt
	}
	if _, ok := raw["files"]; !ok {
		return Preset{}, ErrCorrupt
	}
	if _, ok := raw["writable"]; !ok {
		return Preset{}, ErrCorrupt
	}
	var d diskPreset
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return Preset{}, ErrCorrupt
	}
	normal, err := normalize(Preset(d))
	if err != nil {
		return Preset{}, ErrCorrupt
	}
	canonical, _ := json.Marshal(diskPreset(normal))
	if !bytes.Equal(canonical, b) {
		return Preset{}, ErrCorrupt
	}
	return normal, nil
}

// List returns valid preset names without creating any directory or file.
func List(base, projectID string) ([]string, error) {
	if err := validProject(projectID); err != nil {
		return nil, err
	}
	root, err := baseDir(base, false)
	if errors.Is(err, ErrNotFound) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	project, err := privateDir(filepath.Join(root, projectID), false)
	if errors.Is(err, ErrNotFound) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	presets, err := privateDir(filepath.Join(project, "presets"), false)
	if errors.Is(err, ErrNotFound) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(presets)
	if err != nil {
		return nil, ErrInvalid
	}
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".preset-") {
			continue
		}
		if !namePattern.MatchString(strings.TrimSuffix(name, ".json")) || !strings.HasSuffix(name, ".json") {
			return nil, ErrCorrupt
		}
		presetName := strings.TrimSuffix(name, ".json")
		if _, err := Load(base, projectID, presetName); err != nil {
			return nil, err
		}
		result = append(result, presetName)
	}
	sort.Strings(result)
	return result, nil
}

func normalize(p Preset) (Preset, error) {
	if len(p.Files) == 0 || len(p.Files) > 128 || len(p.Writable) > len(p.Files) {
		return Preset{}, ErrInvalid
	}
	if p.Rules != "" {
		if err := validRelative(p.Rules); err != nil {
			return Preset{}, err
		}
	}
	all := make(map[string]struct{}, len(p.Files))
	files := append([]string(nil), p.Files...)
	for i, path := range files {
		if err := validRelative(path); err != nil {
			return Preset{}, err
		}
		if _, ok := all[path]; ok {
			return Preset{}, ErrInvalid
		}
		all[path] = struct{}{}
		files[i] = path
	}
	writable := append([]string(nil), p.Writable...)
	writableSeen := make(map[string]struct{}, len(writable))
	for i, path := range writable {
		if err := validRelative(path); err != nil {
			return Preset{}, err
		}
		if _, ok := writableSeen[path]; ok {
			return Preset{}, ErrInvalid
		}
		writableSeen[path] = struct{}{}
		writable[i] = path
	}
	for _, path := range writable {
		found := false
		for _, file := range files {
			if path == file {
				found = true
				break
			}
		}
		if !found {
			return Preset{}, ErrInvalid
		}
	}
	sort.Strings(files)
	sort.Strings(writable)
	return Preset{Files: files, Writable: writable, Rules: p.Rules}, nil
}

func validProject(id string) error {
	if !projectPattern.MatchString(id) {
		return ErrInvalid
	}
	return nil
}
func validName(name string) error {
	if !namePattern.MatchString(name) {
		return ErrInvalid
	}
	return nil
}
func validRelative(path string) error {
	if path == "" || strings.IndexFunc(path, unicode.IsControl) >= 0 || !utf8.ValidString(path) || strings.ContainsAny(path, "\x00\r\n") || filepath.IsAbs(path) || strings.Contains(path, "\\") || filepath.Clean(path) != path {
		return ErrInvalid
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, ".") || strings.ContainsAny(part, "\x00\r\n") {
			return ErrInvalid
		}
	}
	return nil
}

func baseDir(path string, create bool) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrInvalid
	}
	abs := filepath.Clean(path)
	info, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) && create {
		if err := os.MkdirAll(abs, 0700); err != nil {
			return "", ErrInvalid
		}
		info, err = os.Lstat(abs)
	}
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", ErrInvalid
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", ErrInvalid
	}
	return real, privateInfo(real, true)
}

func privateDir(path string, create bool) (string, error) {
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return "", ErrInvalid
		}
	}
	return path, privateInfo(path, true)
}
func samePrivateDir(path string) error { return privateInfo(path, true) }
func privateInfo(path string, missingOK bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && missingOK {
		return ErrNotFound
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0700 || !owned(info, false) {
		return ErrInvalid
	}
	return nil
}
func owned(info os.FileInfo, regular bool) bool {
	v, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(v.Uid) == os.Getuid() && (!regular || v.Nlink == 1)
}
func rejectPathLink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return ErrInvalid
	}
	return ErrExists
}
func openPrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !owned(info, true) {
		_ = f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func strictJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := walkJSON(dec); err != nil {
		return err
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return ErrCorrupt
	}
	return nil
}
func walkJSON(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); ok {
		switch d {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				tok, tokenErr := dec.Token()
				key, ok := tok.(string)
				if tokenErr != nil || !ok {
					return ErrCorrupt
				}
				if _, exists := seen[key]; exists {
					return ErrCorrupt
				}
				seen[key] = struct{}{}
				if err := walkJSON(dec); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walkJSON(dec); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
	}
	return nil
}
