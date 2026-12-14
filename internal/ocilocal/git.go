package ocilocal

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type FileState struct {
	Path     string `json:"path"`
	Index    string `json:"index"`
	Worktree string `json:"worktree"`
}

func blob(b string, n int) string {
	data := []byte(fmt.Sprintf("blob %d\x00%s", len(b), b))
	if n == 40 {
		h := sha1.Sum(data)
		return hex.EncodeToString(h[:])
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
func records(data []byte, src map[string]string, index bool) (map[string]string, error) {
	out := map[string]string{}
	for _, row := range strings.Split(string(data), "\x00") {
		if row == "" {
			continue
		}
		meta, n, ok := strings.Cut(row, "\t")
		cols := strings.Fields(meta)
		if _, valid := src[n]; !valid || !ok || len(cols) != 3 || out[n] != "" || (cols[0] != "100644" && cols[0] != "100755") {
			return nil, denied
		}
		oid := cols[2]
		if index {
			if cols[2] != "0" {
				return nil, denied
			}
			oid = cols[1]
		} else if cols[1] != "blob" {
			return nil, denied
		}
		if _, e := hex.DecodeString(oid); e != nil || (len(oid) != 40 && len(oid) != 64) {
			return nil, denied
		}
		out[n] = oid
	}
	return out, nil
}

func safeGitDir(path string) bool {
	st, e := os.Stat(path)
	return e == nil && st.IsDir() && st.Mode().Perm()&0022 == 0 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Getuid()
}

// Linked worktrees may be siblings. Require reciprocal pointers and a
// canonical private metadata tree, never just a path named by a project.
func GitAvailable(root string) bool { _, _, ok := resolveGit(root); return ok }
func gitLine(p string) string {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 4096 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return ""
	}
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ""
	}
	defer f.Close()
	if now, e := f.Stat(); e != nil || !os.SameFile(now, st) {
		return ""
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	v := strings.TrimSuffix(string(b), "\n")
	if e != nil || len(b) > 4096 || strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}
func resolveGit(root string) (string, string, bool) {
	g := filepath.Join(root, ".git")
	if st, e := os.Lstat(g); e == nil && st.IsDir() && safeGitDir(g) {
		return g, g, true
	}
	x, ok := strings.CutPrefix(gitLine(g), "gitdir: ")
	if !ok || x == "" {
		return "", "", false
	}
	if !filepath.IsAbs(x) {
		x = filepath.Join(root, x)
	}
	resolved, e := filepath.EvalSymlinks(x)
	if e != nil || resolved != x {
		return "", "", false
	}
	parent := filepath.Dir(x)
	common := filepath.Dir(parent)
	if filepath.Base(parent) != "worktrees" || filepath.Base(common) != ".git" || !safeGitDir(x) || !safeGitDir(parent) || !safeGitDir(common) {
		return "", "", false
	}
	back := gitLine(filepath.Join(x, "gitdir"))
	if back == "" {
		return "", "", false
	}
	if !filepath.IsAbs(back) {
		back = filepath.Join(x, back)
	}
	if filepath.Clean(back) != g || gitLine(filepath.Join(x, "commondir")) != "../.." {
		return "", "", false
	}
	return x, common, true
}

// Compare raw content only. Never invoke status, diff, filters or hooks.
// Only Git metadata and the explicitly selected source files are readable.
func git(ctx context.Context, root string, sources map[string]string) ([]FileState, error) {
	dir, readRoot, ok := resolveGit(root)
	if !ok {
		return nil, denied
	}
	keys := make([]string, 0, len(sources))
	for k := range sources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := []string{"GIT_DIR=" + dir, "GIT_WORK_TREE=" + root, "GIT_NO_LAZY_FETCH=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ALLOW_PROTOCOL=", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0"}
	runGit := func(a ...string) ([]byte, bool, error) {
		args := []string{"--no-pager", "--no-replace-objects", "--literal-pathspecs", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"}
		return run(ctx, 5*time.Second, root, readRoot, xcode+"/usr", xcode+"/usr/bin/git", `(allow file-read-metadata)(allow file-read* (literal (param "WORK")))`, env, append(args, a...)...)
	}
	raw, ok, e := runGit(append([]string{"ls-files", "--stage", "-z", "--"}, keys...)...)
	if e != nil || !ok {
		return nil, denied
	}
	idx, e := records(raw, sources, true)
	if e != nil {
		return nil, e
	}
	_, exists, e := runGit("rev-parse", "--verify", "--quiet", "HEAD^{tree}")
	if e != nil {
		return nil, denied
	}
	head := map[string]string{}
	if exists {
		raw, ok, e = runGit(append([]string{"ls-tree", "-z", "HEAD", "--"}, keys...)...)
		if e != nil || !ok {
			return nil, denied
		}
		head, e = records(raw, sources, false)
		if e != nil {
			return nil, e
		}
	}
	out := []FileState{}
	for _, k := range keys {
		h, i := head[k], idx[k]
		s := FileState{k, "same", "same"}
		switch {
		case !exists:
			s.Index = "no-head"
		case h == i:
		case h == "":
			s.Index = "added"
		case i == "":
			s.Index = "deleted"
		default:
			s.Index = "modified"
		}
		switch {
		case i == "":
			s.Worktree = "untracked"
		case blob(sources[k], len(i)) != i:
			s.Worktree = "modified"
		}
		out = append(out, s)
	}
	return out, nil
}
