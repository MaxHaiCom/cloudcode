package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

const maxData = 16 << 20
const maxFrame = 25 << 20
const maxEntries = 512

var errChanging = errors.New("历史正在写入或末行未完成")
var invalid = errors.New("无效的会话数据，已停止同步")
var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var agentLog = regexp.MustCompile("^agent-[A-Za-z0-9_-]{1,96}[.]jsonl$")
var projectID = regexp.MustCompile("^[a-f0-9]{64}$")

type entry struct {
	Name     string
	Data     []byte
	Modified int64
}
type snapshot []entry

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// Archive paths are relative to this one project's transcript directory.
// No settings, hooks, server configuration, OAuth material or arbitrary files.
func logName(s string) bool {
	p := strings.Split(s, "/")
	return (len(p) == 1 && strings.HasSuffix(s, ".jsonl") && uuid.MatchString(strings.TrimSuffix(s, ".jsonl"))) ||
		(len(p) == 3 && uuid.MatchString(p[0]) && p[1] == "subagents" && agentLog.MatchString(p[2]))
}
func validate(s snapshot) error {
	if len(s) > maxEntries {
		return invalid
	}
	last := ""
	n := 0
	for _, e := range s {
		n += len(e.Data)
		if n > maxData || e.Name <= last || !logName(e.Name) || e.Modified <= 0 || len(e.Data) == 0 || e.Data[len(e.Data)-1] != '\n' {
			return invalid
		}
		// Interrupted writes never replace a previously acknowledged transcript.
		for _, line := range bytes.Split(bytes.TrimSuffix(e.Data, []byte{'\n'}), []byte{'\n'}) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
				return invalid
			}
		}
		last = e.Name
	}
	return nil
}
func decode(b []byte) (snapshot, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var s snapshot
	if len(b) > maxFrame || json.Unmarshal(b, &s) != nil || len(s) == 0 || validate(s) != nil {
		return nil, invalid
	}
	// Only accept the canonical encoding produced below, no ignored fields.
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(canonical, b) {
		return nil, invalid
	}
	return s, nil
}
func encode(s snapshot) ([]byte, error) {
	if len(s) == 0 {
		return nil, nil
	}
	if err := validate(s); err != nil {
		return nil, err
	}
	return json.Marshal(s)
}
func restore(dir string, b []byte) error {
	s, err := decode(b)
	if err != nil {
		return err
	}
	return restoreLogs(dir, s)
}
func restoreLogs(dir string, s snapshot) error {
	// dir is a freshly created session root, not the user's real ~/.claude.
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, e := range s {
		dest := filepath.Join(dir, e.Name)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, we := f.Write(e.Data)
		ce := f.Close()
		when := time.Unix(0, e.Modified)
		if we != nil || ce != nil || os.Chtimes(dest, when, when) != nil {
			return invalid
		}
	}
	return nil
}
func capture(dir string) ([]byte, error) {
	b, partial, e := checkpoint(dir, nil)
	if e == nil && partial {
		return nil, errChanging
	}
	return b, e
}

// Accept only complete, stable JSONL records. A partial file cannot suppress
// progress in other files. Counts and byte budgets include partial data.
func checkpoint(dir string, prev snapshot) ([]byte, bool, error) {
	var scratch []byte
	files, partial, err := scanLogs(dir, prev, &scratch, nil)
	if err != nil {
		return nil, false, err
	}
	data, e := encode(files)
	return data, partial, e
}

// Always compare every acknowledged byte, even on a metadata cache hit.
// A single bounded workspace belongs to this channel, never another session.
func comparePrefix(f *os.File, prior []byte, scratch *[]byte) error {
	if len(prior) > 0 && len(*scratch) == 0 {
		*scratch = make([]byte, 64<<10)
	}
	for len(prior) > 0 {
		buf := (*scratch)[:min(len(*scratch), len(prior))]
		if _, err := io.ReadFull(f, buf); err != nil || !bytes.Equal(buf, prior[:len(buf)]) {
			return invalid
		}
		prior = prior[len(buf):]
	}
	return nil
}

func walkLogs(root *os.Root, visit func(string, fs.DirEntry) error) error {
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p == "." || uuid.MatchString(p) || (strings.HasSuffix(p, "/subagents") && uuid.MatchString(strings.TrimSuffix(p, "/subagents"))) {
				return nil
			}
			return fs.SkipDir
		}
		if !logName(p) {
			return nil
		}
		return visit(p, d)
	})
}

func scanLogs(dir string, prev snapshot, scratch *[]byte, idle *idleLogs) (snapshot, bool, error) {
	old := map[string]entry{}
	for _, f := range prev {
		old[f.Name] = f
	}
	partial := false
	count := 0
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	var files snapshot
	left := maxData
	err = walkLogs(root, func(p string, d fs.DirEntry) error {
		count++
		if count > maxEntries || !d.Type().IsRegular() {
			return invalid
		}
		// Nonblocking open even if a regular file was replaced by a pipe.
		f, e := root.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return invalid
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() > int64(left) {
			return invalid
		}
		prior := old[p]
		if idle != nil {
			idle.watch(p, f, info)
		}
		n := len(prior.Data)
		if info.Size() < int64(n) || comparePrefix(f, prior.Data, scratch) != nil {
			return invalid
		}
		var b []byte
		if info.Size() > int64(n) {
			b, e = io.ReadAll(io.LimitReader(f, int64(left-n+1)))
			if e != nil || len(b) > left-n {
				return invalid
			}
		}
		after, e := f.Stat()
		if e != nil || after.Sys().(*syscall.Stat_t).Nlink != 1 {
			return invalid
		}
		left -= n + len(b)
		if int64(n+len(b)) != info.Size() || after.Size() != info.Size() || after.ModTime() != info.ModTime() {
			partial = true
			if n > 0 {
				files = append(files, prior)
			}
			return nil
		}
		if n+len(b) == 0 || len(b) > 0 && b[len(b)-1] != '\n' {
			partial = true
			b = b[:bytes.LastIndexByte(b, '\n')+1]
		}
		if n+len(b) == 0 {
			return nil
		}
		if len(b) == 0 {
			files = append(files, prior)
		} else {
			if n > 0 {
				b = append(prior.Data[:n:n], b...)
			}
			files = append(files, entry{p, b, info.ModTime().UnixNano()})
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	// A child can finish its first write before its parent. Leave such data
	// pending until its root has a complete record. Other families may advance.
	heads := map[string]bool{}
	for _, f := range files {
		if !strings.Contains(f.Name, "/") {
			heads[f.Name] = true
		}
	}
	accepted := files[:0]
	for _, f := range files {
		if rootID, _, child := strings.Cut(f.Name, "/"); child {
			if !heads[rootID+".jsonl"] {
				partial = true
				continue
			}
		}
		accepted = append(accepted, f)
	}
	if !retains(prev, accepted) {
		return nil, false, invalid
	}
	return accepted, partial, nil
}
func retains(previous, next snapshot) bool {
	found := map[string][]byte{}
	for _, e := range next {
		found[e.Name] = e.Data
	}
	for _, e := range previous {
		if !bytes.HasPrefix(found[e.Name], e.Data) {
			return false
		}
	}
	return true
}
