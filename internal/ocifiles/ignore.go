package ocifiles

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Only project-local ignore rules are inputs. Never execute Git in the
// checkout or read its index, config, attributes, hooks or working tree.
var errIgnore = errors.New("无法安全核验项目 .gitignore，已停止自动授权。请检查规则文件和本机 Git，或改用逐文件授权")
var errNested = errors.New("所选目录位于另一个 Git 项目内，请切换到对应的项目根目录")

type rules struct {
	root  string
	bytes int
}

func (r *rules) close() {
	if r.root != "" {
		os.RemoveAll(r.root)
	}
}

func (r *rules) add(dir string, f *os.File) error {
	fd := int(f.Fd())
	var st unix.Stat_t
	if dir != "." {
		e := unix.Fstatat(fd, ".git", &st, unix.AT_SYMLINK_NOFOLLOW)
		if e == nil {
			return errNested
		}
		if e != unix.ENOENT {
			return errIgnore
		}
	}
	e := unix.Fstatat(fd, ".gitignore", &st, unix.AT_SYMLINK_NOFOLLOW)
	if e == unix.ENOENT {
		return nil
	}
	if e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errIgnore
	}
	body, _, info, e := readAt(fd, ".gitignore")
	if e != nil || fileIDFromInfo(info) != (fileID{uint64(st.Dev), uint64(st.Ino)}) {
		return errIgnore
	}
	if body == "" {
		return nil
	}
	r.bytes += len(body)
	if r.bytes > 2<<20 {
		return errIgnore
	}
	if r.root == "" {
		r.root, e = os.MkdirTemp("", "cloudcode-rules-")
		if e != nil {
			return errIgnore
		}
		repo := filepath.Join(r.root, "metadata")
		for _, part := range []string{"refs", "objects"} {
			if os.MkdirAll(filepath.Join(repo, part), 0700) != nil {
				return errIgnore
			}
		}
		if os.WriteFile(filepath.Join(repo, "HEAD"), []byte("ref: refs/heads/cloudcode\n"), 0600) != nil {
			return errIgnore
		}
	}
	dst := filepath.Join(r.root, "work", dir)
	if os.MkdirAll(dst, 0700) != nil {
		return errIgnore
	}
	out, e := os.OpenFile(filepath.Join(dst, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errIgnore
	}
	_, e = out.WriteString(body)
	if out.Close() != nil || e != nil {
		return errIgnore
	}
	return nil
}

// Evaluate one breadth level at a time, pruning excluded directories
// before enumerating their children. Names use NUL separators, never argv.
func (r *rules) excluded(names []string) (map[string]bool, error) {
	blocked := map[string]bool{}
	if r.root == "" || len(names) == 0 {
		return blocked, nil
	}
	// Do not read the checkout's Git config. Take the union of exclusions
	// so a case-insensitive negation cannot authorize additional files.
	for _, setting := range []string{"true", "false"} {
		if _, e := r.check(names, blocked, setting); e != nil {
			return nil, e
		}
	}
	return blocked, nil
}

func (r *rules) check(names []string, blocked map[string]bool, setting string) (map[string]bool, error) {
	var b bytes.Buffer
	for _, p := range names {
		// Git treats "branch/" as matching "branch/*" even when the
		// directory itself is not ignored. Mirror just its type.
		q := strings.TrimSuffix(p, "/")
		if p != q && os.MkdirAll(filepath.Join(r.root, "work", q), 0700) != nil {
			return nil, errIgnore
		}
		b.WriteString(q)
		b.WriteByte(0)
	}
	exe := "/usr/bin/git"
	if runtime.GOOS == "darwin" {
		exe = "/Applications/Xcode.app/Contents/Developer/usr/bin/git"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-c", "core.ignorecase="+setting, "-c", "core.excludesFile=/dev/null", "-c", "core.fsmonitor=false", "check-ignore", "--no-index", "-z", "--stdin")
	cmd.Dir = filepath.Join(r.root, "work")
	cmd.Env = []string{"HOME=/var/empty", "LANG=C", "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "GIT_DIR=" + filepath.Join(r.root, "metadata"), "GIT_WORK_TREE=" + cmd.Dir}
	var diagnostics bytes.Buffer
	cmd.Stdin = &b
	cmd.Stderr = &diagnostics
	out, e := cmd.Output()
	if diagnostics.Len() > 0 || ctx.Err() != nil || b.Len() != 0 {
		return nil, errIgnore
	}
	if e != nil {
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || len(out) != 0 {
			return nil, errIgnore
		}
		return blocked, nil
	}
	if len(out) == 0 || out[len(out)-1] != 0 {
		return nil, errIgnore
	}
	pos := 0
	for _, name := range strings.Split(string(out[:len(out)-1]), "\x00") {
		for pos < len(names) && strings.TrimSuffix(names[pos], "/") != name {
			pos++
		}
		if pos == len(names) {
			return nil, errIgnore
		}
		blocked[names[pos]] = true
		pos++
	}
	return blocked, nil
}

// Load ancestor rules for a scoped scan or a new file. Include directory
// markers in the query so a negation cannot reopen an excluded parent.
func (r *rules) ancestors(s *Store, target string, dir bool) error {
	if target == "." {
		return nil
	}
	parts := strings.Split(target, "/")
	var check []string
	parent := "."
	for i, part := range parts {
		marker := filepath.Join(parent, "marker")
		f, e := s.findParent(marker)
		if e == unix.ENOENT && !dir {
			parent = filepath.Join(parent, part)
			p := parent
			if i < len(parts)-1 {
				p += "/"
			}
			check = append(check, p)
			continue
		}
		if e != nil {
			return e
		}
		e = r.add(parent, f)
		ok := s.stillParent(marker, f)
		f.Close()
		if e != nil {
			return e
		}
		if !ok {
			return ErrConflict
		}
		parent = filepath.Join(parent, part)
		p := parent
		if i < len(parts)-1 || dir {
			p += "/"
		}
		check = append(check, p)
	}
	excluded, e := r.excluded(check)
	if e != nil {
		return e
	}
	if len(excluded) > 0 {
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) canCreate(name string) bool {
	if !sourcePath(name) || s.scope != "" && s.scope != "." && !strings.HasPrefix(name, s.scope+"/") {
		return false
	}
	var r rules
	defer r.close()
	return r.ancestors(s, name, false) == nil
}
