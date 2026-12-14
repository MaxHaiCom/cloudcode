// Package ocifiles exposes a deliberately small, allowlisted text-file store.
// It is intended for a Mac project bridge. The store never follows symlinks,
// restricts creation to authorized paths, and performs optimistic hash-checked
// writes. Files can still be changed by another process after the final check.
package ocifiles

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/MaxHaiCom/cloudcode/internal/ociexchange"
	"golang.org/x/sys/unix"
)

const maxFileSize = 256 * 1024

var (
	ErrGrantPending = errors.New("session grant is not durable yet")
	ErrClosed       = errors.New("file store is closed")
	ErrUnauthorized = errors.New("file is not allowlisted")
	ErrConflict     = errors.New("file changed since it was read")
	ErrInvalidFile  = errors.New("file is not an allowed text file")
	ErrCheckpoint   = errors.New("本机写入前备份失败，已阻止写入")
	ErrUnconfirmed  = errors.New("发布后未确认落盘，停止文件访问，请先核对本机文件和 cloudcode changes")
)

type Store struct {
	guardWrites  bool
	mu           sync.Mutex
	root         string
	rootID       fileID
	allowParents bool
	recovery     string
	allowed      map[string]struct{}
	development  map[string]bool
	scope        string
	before       func(Change) error
	syncParent   func(*os.File) error
	closed       bool
}

func (s *Store) canMakeParents(path string) bool {
	// An offline checkpoint can recreate only the exact paths it captured.
	_, explicit := s.allowed[path]
	return (s.development == nil && s.allowParents && explicit && !Sensitive(path)) || s.canCreate(path)
}
func (s *Store) ParentsAllowed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.development != nil && s.allowParents
}

func (s *Store) AllowParents() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowParents = true
}
func (s *Store) EnableDevelopment(writable map[string]bool) {
	s.EnableScope(writable, ".")
}

func (s *Store) EnableScope(writable map[string]bool, dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scope = dir
	s.development = make(map[string]bool)
	for p := range s.allowed {
		if writable[p] {
			s.development[p] = true
		}
	}
}

func (s *Store) Development() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && s.development != nil
}

func (s *Store) Scope() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.development == nil {
		return ""
	}
	if s.scope == "" {
		return "."
	}
	return s.scope
}

// LiveGrants snapshots both sets under the same lock, including new and moved files.
func (s *Store) LiveGrants() (read, write []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name := range s.allowed {
		read = append(read, name)
		if s.development[name] {
			write = append(write, name)
		}
	}
	sort.Strings(read)
	sort.Strings(write)
	return
}
func (s *Store) DevelopmentWrites() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	names := make([]string, 0, len(s.development))
	for p := range s.development {
		names = append(names, p)
	}
	sort.Strings(names)
	return names
}

type fileID struct{ dev, ino uint64 }

func Open(root string, allowed []string) (*Store, error) {
	if root == "" {
		return nil, ErrInvalidFile
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, ErrInvalidFile
	}
	st, err := os.Lstat(abs)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, ErrInvalidFile
	}
	id, ok := identity(st)
	if !ok || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
		return nil, ErrInvalidFile
	}
	set := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		clean, err := validateName(name)
		if err != nil {
			return nil, err
		}
		set[clean] = struct{}{}
	}
	return &Store{root: abs, rootID: id, allowed: set, syncParent: (*os.File).Sync}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// Inspect metadata without reading the file or granting a future wildcard.
func (s *Store) CheckPaths(writes map[string]bool) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	create := map[string]bool{}
	seen := map[fileID]bool{}
	for p := range s.allowed {
		dir, e := s.findParent(p)
		if e == unix.ENOENT && s.allowParents && writes[p] && s.canMakeParents(p) {
			create[p] = true
			continue
		}
		if e != nil {
			return nil, ErrInvalidFile
		}
		var st unix.Stat_t
		e = unix.Fstatat(int(dir.Fd()), filepath.Base(p), &st, unix.AT_SYMLINK_NOFOLLOW)
		dir.Close()
		if e == unix.ENOENT && writes[p] {
			create[p] = true
			continue
		}
		id := fileID{uint64(st.Dev), uint64(st.Ino)}
		if e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != os.Geteuid() || st.Mode&0422 != 0400 || st.Size > maxFileSize || seen[id] || writes[p] && st.Mode&0200 == 0 {
			return nil, errors.New("授权路径缺失、重复、过大或权限不安全，请核对 " + strconv.Quote(p))
		}
		seen[id] = true
	}
	return create, nil
}

// Granted enumerates the original fixed grant, even if a file disappears.
// Local test and Git actions must never report success on a reduced subset.
func (s *Store) Granted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.rootOK() {
		return nil
	}
	result := make([]string, 0, len(s.allowed))
	for name := range s.allowed {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func (s *Store) List() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.rootOK() {
		return nil
	}
	result := make([]string, 0, len(s.allowed))
	for name := range s.allowed {
		if _, _, err := s.readLocked(name); err == nil {
			result = append(result, name)
		}
	}
	sort.Strings(result)
	return result
}

func (s *Store) Read(name string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", "", ErrClosed
	}
	return s.readLocked(name)
}

func (s *Store) Write(name, expectedSHA256, content string) (string, error) {
	return s.WriteContext(context.Background(), name, expectedSHA256, content)
}

func (s *Store) WriteContext(ctx context.Context, name, expectedSHA256, content string) (string, error) {
	return s.write(ctx, name, expectedSHA256, content, nil)
}

func (s *Store) write(ctx context.Context, name, expectedSHA256, content string, revision *Stamp) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if s.closed {
		return "", ErrClosed
	}
	_, granted := s.allowed[name]
	if granted && s.development != nil && !s.development[name] {
		return "", ErrUnauthorized
	}
	if !granted && !(s.development != nil && expectedSHA256 == "new" && len(s.allowed) < DevelopmentLimit) {
		return "", ErrUnauthorized
	}
	clean, err := validateName(name)
	if err != nil || clean != name || !validText([]byte(content)) {
		return "", ErrInvalidFile
	}
	if len(content) > maxFileSize {
		return "", ErrInvalidFile
	}
	if s.guardWrites && (Sensitive(name) || Sensitive(content)) {
		return "", ErrSensitive
	}
	var createdDirs []createdParent
	keepDirs := false
	if expectedSHA256 == "new" && (!granted || filepath.Dir(name) != ".") {
		f, err := s.findParent(name)
		if f != nil {
			f.Close()
		}
		if err != nil && (!s.allowParents || err != unix.ENOENT) {
			return "", ErrUnauthorized
		}
		if !granted || err != nil {
			if !s.rootOK() || !s.canMakeParents(name) {
				return "", ErrUnauthorized
			}
			var e error
			createdDirs, e = s.ensureParents(name)
			defer func() {
				if !keepDirs {
					s.removeCreatedParents(createdDirs)
				}
			}()
			if e != nil {
				return "", e
			}
			if !s.canMakeParents(name) {
				return "", ErrUnauthorized
			}
		}
	}

	parent, e := s.parent(name)
	if e != nil {
		return "", e
	}
	defer parent.Close()
	fd := int(parent.Fd())
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return "", ErrConflict
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	base := filepath.Base(name)
	var old os.FileInfo
	var before string
	mode := os.FileMode(0600)
	if expectedSHA256 != "new" {
		body, hash, st, e := readAt(fd, base)
		if e != nil || hash != expectedSHA256 || st.Mode().Perm()&0200 == 0 {
			return "", ErrConflict
		}
		if s.guardWrites && Sensitive(body) {
			return "", ErrSensitive
		}
		if revision != nil && s.stamp(st) != *revision {
			return "", ErrConflict
		}
		if body == content {
			return hash, nil
		}
		before = body
		old = st
		mode = st.Mode().Perm()
	} else {
		var st unix.Stat_t
		if unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return "", ErrConflict
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", ErrInvalidFile
	}
	tmp := ".ocifiles-" + hex.EncodeToString(nonce[:])
	t, e := unix.Openat(fd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if e != nil {
		return "", ErrInvalidFile
	}
	f := os.NewFile(uintptr(t), tmp)
	defer f.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(fd, tmp, 0)
		}
	}()
	if _, e = f.WriteString(content); e != nil || f.Chmod(mode) != nil || f.Sync() != nil {
		return "", ErrInvalidFile
	}
	staged, err := f.Stat()
	if err != nil || !singleLink(staged) {
		return "", ErrInvalidFile
	}
	digest := sha256.Sum256([]byte(content))
	next := hex.EncodeToString(digest[:])
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if s.before != nil {
		entry := Change{Path: name, Created: old == nil, Before: []byte(before), After: next, File: s.stamp(staged)}
		if old != nil {
			entry.Source = s.stamp(old)
		}
		if err := s.before(entry); err != nil {
			return "", errors.Join(ErrCheckpoint, err)
		}
	}
	if !s.stillParent(name, parent) || ctx.Err() != nil {
		return "", ErrConflict
	}
	_, stagedHash, pending, e := readAt(fd, tmp)
	if e != nil || stagedHash != next || !os.SameFile(staged, pending) || s.stamp(staged) != s.stamp(pending) {
		cleanup = false
		return "", ErrConflict
	}
	// Exclusive publication cannot overwrite a file that appeared while we
	// were preparing our update. Existing files use a final CAS-style recheck.
	if old == nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if ociexchange.Publish(fd, tmp, base) != nil {
			return "", ErrConflict
		}
	} else {
		_, hash, st, e := readAt(fd, base)
		if e != nil || hash != expectedSHA256 || !os.SameFile(old, st) || s.stamp(old) != s.stamp(st) {
			return "", ErrConflict
		}
		// Once exchanged, tmp holds a file we did not create. The ordinary
		// error cleanup must never unlink it on a detected conflict.
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		swapped, err := exchangeChecked(fd, tmp, base, old, expectedSHA256)
		if swapped {
			cleanup = false
			if err != nil {
				_ = parent.Sync()
				s.closed = true
				return "", &RecoveryError{Backup: filepath.Join(filepath.Dir(name), tmp)}
			}
		}
		if err != nil {
			return "", err
		}
	}
	cleanup = false
	_, finalHash, actual, readErr := readAt(fd, base)
	if s.syncParent(parent) != nil || !s.stillParent(name, parent) || readErr != nil || finalHash != next || !os.SameFile(staged, actual) || s.stamp(staged) != s.stamp(actual) {
		s.closed = true
		return "", ErrUnconfirmed
	}
	if !granted {
		s.allowed[name] = struct{}{}
		s.development[name] = true
	}
	if len(createdDirs) > 0 {
		keepDirs = true
	}
	return next, nil
}

// ensureParents creates only missing, private directories below the pinned
// project root. Every component is opened with O_NOFOLLOW and rechecked by
// inode ownership before the next component is reached.
type createdParent struct {
	path string
	id   fileID
}

func (s *Store) ensureParents(name string) ([]createdParent, error) {
	parts := strings.Split(filepath.Dir(name), "/")
	if len(parts) == 1 && parts[0] == "." {
		return nil, nil
	}
	fd, e := unix.Open(s.root, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrInvalidFile
	}
	defer func() { _ = unix.Close(fd) }()
	var stRoot unix.Stat_t
	if unix.Fstat(fd, &stRoot) != nil || uint64(stRoot.Dev) != s.rootID.dev || uint64(stRoot.Ino) != s.rootID.ino || int(stRoot.Uid) != os.Geteuid() || stRoot.Mode&0022 != 0 {
		return nil, ErrInvalidFile
	}
	var made []createdParent
	path := ""
	for _, seg := range parts {
		if seg == "." || seg == "" {
			continue
		}
		current := seg
		if path != "" {
			current = path + "/" + seg
		}
		created := false
		probe, probeErr := unix.Openat(fd, seg, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if probeErr == nil {
			unix.Close(probe)
			e = nil
		} else {
			e = probeErr
		}
		if e != nil {
			if e != unix.ENOENT {
				return made, ErrInvalidFile
			}
			if e = unix.Mkdirat(fd, seg, 0700); e != nil && e != unix.EEXIST {
				return made, ErrInvalidFile
			}
			if e == nil {
				created = true
			}
		}
		next, e := unix.Openat(fd, seg, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return made, ErrInvalidFile
		}
		var st unix.Stat_t
		if unix.Fstat(next, &st) != nil || uint64(st.Dev) != s.rootID.dev || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
			unix.Close(next)
			return made, ErrInvalidFile
		}
		failed := created && unix.Fsync(fd) != nil
		unix.Close(fd)
		fd = next
		path = current
		if created {
			made = append(made, createdParent{path: current, id: fileID{uint64(st.Dev), uint64(st.Ino)}})
		}
		if failed {
			return made, ErrInvalidFile
		}
	}
	return made, nil
}

func (s *Store) removeCreatedParents(paths []createdParent) {
	for i := len(paths) - 1; i >= 0; i-- {
		p := paths[i]
		parent, e := s.parent(p.path)
		if e != nil {
			continue
		}
		fd := int(parent.Fd())
		name := filepath.Base(p.path)
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && int(st.Uid) == os.Geteuid() && st.Mode&0022 == 0 && (fileID{uint64(st.Dev), uint64(st.Ino)}) == p.id {
			_ = unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
		}
		parent.Close()
	}
}

// Pin each parent by descriptor instead of resolving the same path again
// during the write. Never follow a replaced directory or a final symlink.
func (s *Store) parent(name string) (*os.File, error) {
	f, e := s.findParent(name)
	if e != nil {
		return nil, ErrInvalidFile
	}
	return f, nil
}
func (s *Store) findParent(name string) (*os.File, error) {
	fd, e := unix.Open(s.root, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrInvalidFile
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != s.rootID.dev || uint64(st.Ino) != s.rootID.ino || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
		unix.Close(fd)
		return nil, ErrInvalidFile
	}
	parts := strings.Split(name, "/")
	for _, seg := range parts[:len(parts)-1] {
		next, e := unix.Openat(fd, seg, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, e
		}
		if unix.Fstat(next, &st) != nil || uint64(st.Dev) != s.rootID.dev || int(st.Uid) != os.Geteuid() || st.Mode&0022 != 0 {
			unix.Close(next)
			return nil, ErrInvalidFile
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), filepath.Dir(name)), nil
}
func (s *Store) stillParent(name string, old *os.File) bool {
	f, e := s.parent(name)
	if e != nil {
		return false
	}
	defer f.Close()
	a, err1 := old.Stat()
	b, err2 := f.Stat()
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

func readAt(fd int, base string) (string, string, os.FileInfo, error) {
	t, e := unix.Openat(fd, base, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return "", "", nil, ErrInvalidFile
	}
	f := os.NewFile(uintptr(t), base)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || !singleLink(st) || st.Size() > maxFileSize || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return "", "", nil, ErrInvalidFile
	}
	b := make([]byte, int(st.Size()))
	_, e = io.ReadFull(f, b)
	end, statErr := f.Stat()
	var now unix.Stat_t
	if e != nil || statErr != nil || end.Size() != st.Size() || !end.ModTime().Equal(st.ModTime()) || end.Mode() != st.Mode() || !singleLink(end) ||
		unix.Fstatat(fd, base, &now, unix.AT_SYMLINK_NOFOLLOW) != nil || fileIDFromInfo(st) != (fileID{uint64(now.Dev), uint64(now.Ino)}) || !validText(b) {
		return "", "", nil, ErrInvalidFile
	}
	digest := sha256.Sum256(b)
	return string(b), hex.EncodeToString(digest[:]), st, nil
}
func (s *Store) readLocked(name string) (string, string, error) {
	if _, ok := s.allowed[name]; !ok {
		return "", "", ErrUnauthorized
	}
	f, e := s.parent(name)
	if e != nil {
		return "", "", e
	}
	defer f.Close()
	b, h, _, e := readAt(int(f.Fd()), filepath.Base(name))
	if e != nil || !s.stillParent(name, f) {
		return "", "", ErrInvalidFile
	}
	return b, h, nil
}
func (s *Store) rootOK() bool {
	st, err := os.Lstat(s.root)
	id, ok := identity(st)
	return err == nil && ok && st.IsDir() && id == s.rootID
}
func validateName(name string) (string, error) {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\r\n") || filepath.IsAbs(name) || strings.ContainsAny(name, `\\`) || filepath.Clean(name) != name {
		return "", ErrUnauthorized
	}
	if len(name) > 1024 || strings.IndexFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0 {
		return "", ErrUnauthorized
	}
	parts := strings.Split(name, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasPrefix(part, ".") {
			return "", ErrUnauthorized
		}
		lower := strings.ToLower(part)
		if sensitiveName(lower) {
			return "", ErrUnauthorized
		}
	}
	return name, nil
}

func sensitiveName(name string) bool {
	switch name {
	case "node_modules", "vendor", "deriveddata", "target", "dist", "coverage":
		return true
	}
	return IsProtectedComponent(name)
}

// IsProtectedComponent applies the same sensitive name rules to a build input
// and the file bridge. Explicitly named source exceptions still get scanned.
func IsProtectedComponent(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "design-tokens.ts", "design-tokens.tsx", "design-tokens.js", "tokenizer.js", "tokenizer.ts", "tokenizer.py", "tokenizer.go":
		return false
	}
	if strings.HasPrefix(name, "id_ecdsa") || strings.HasPrefix(name, "id_dsa") || strings.HasPrefix(name, "id_xmss") {
		return true
	}
	for _, p := range []string{"credentials", "credential", "secret", "password", "passwd", "token", "cookie", "oauth", "id_rsa", "id_ed25519"} {
		if name == p || strings.Contains(name, p) {
			return true
		}
	}
	return strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key") || strings.HasSuffix(name, ".p12") || strings.HasSuffix(name, ".pfx")
}

func validText(data []byte) bool { return utf8.Valid(data) && !strings.ContainsRune(string(data), 0) }

func identity(st os.FileInfo) (fileID, bool) {
	if st == nil {
		return fileID{}, false
	}
	return fileIDFromInfo(st), true
}
func fileIDFromInfo(st os.FileInfo) fileID {
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fileID{}
	}
	return fileID{uint64(v.Dev), uint64(v.Ino)}
}
func singleLink(st os.FileInfo) bool { v, ok := st.Sys().(*syscall.Stat_t); return ok && v.Nlink == 1 }

// RecoveryError is local-only. Do not disclose the backup name to a tool.
type RecoveryError struct{ Backup string }

func (e *RecoveryError) Error() string {
	return "concurrent save detected, file access disabled; displaced version preserved"
}

// Check the displaced inode after the exchange. If another editor raced the
// final precheck, both files are preserved and further writes are stopped.
func exchangeChecked(fd int, tmp, base string, old os.FileInfo, want string) (bool, error) {
	if ociexchange.Swap(fd, tmp, base) != nil {
		return false, ErrConflict
	}
	_, hash, st, e := readAt(fd, tmp)
	if e != nil || hash != want || !os.SameFile(old, st) || old.Mode() != st.Mode() {
		return true, ErrConflict
	}
	if unix.Unlinkat(fd, tmp, 0) != nil {
		return true, ErrInvalidFile
	}
	return true, nil
}
