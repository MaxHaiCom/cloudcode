package ocifiles

// This file contains explicit, local-only file lifecycle operations. They are
// intentionally not exposed as MCP tools by this package. Callers must supply
// the last observed SHA-256 and the Store still enforces the grant, scope,
// ignore rules, ownership and no-link checks.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var (
	ErrRecycleMissing = errors.New("recycle entry not found")
	ErrDestination    = errors.New("destination already exists or is not a safe source path")
)

const recycleDirName = ".cloudcode-recycle-v1"

type recycleMeta struct {
	Path string `json:"path"`
	Hash string `json:"sha256"`
}

// Move atomically moves one explicitly granted writable source file to a new
// non-existing project-relative source path. It never follows a link and never
// overwrites the destination. The caller must re-read after a conflict.
func (s *Store) Move(ctx context.Context, from, to, expectedSHA256 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || s.closed || from == to {
		return ErrConflict
	}
	if !s.mutablePath(from) || !s.safeDestination(to) || expectedSHA256 == "" {
		return ErrUnauthorized
	}
	src, err := s.parent(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := s.parent(to)
	if err != nil {
		return err
	}
	defer dst.Close()
	body, hash, st, err := readAt(int(src.Fd()), filepath.Base(from))
	if err != nil || hash != expectedSHA256 || Sensitive(body) || !st.Mode().IsRegular() {
		return ErrConflict
	}
	var present unix.Stat_t
	if unix.Fstatat(int(dst.Fd()), filepath.Base(to), &present, unix.AT_SYMLINK_NOFOLLOW) == nil {
		return ErrDestination
	}
	if ctx.Err() != nil || !s.stillParent(from, src) || !s.stillParent(to, dst) {
		return ErrConflict
	}
	if err := renameNoReplace(int(src.Fd()), filepath.Base(from), int(dst.Fd()), filepath.Base(to)); err != nil {
		if err == unix.EEXIST || err == unix.ENOTEMPTY {
			return ErrDestination
		}
		return ErrConflict
	}
	if err := s.verifyMove(src, filepath.Base(from), dst, filepath.Base(to), st, hash); err != nil {
		return err
	}
	if ctx.Err() != nil || s.syncParent(src) != nil || s.syncParent(dst) != nil || !s.stillParent(from, src) || !s.stillParent(to, dst) {
		s.closed = true
		return ErrUnconfirmed
	}
	delete(s.allowed, from)
	s.allowed[to] = struct{}{}
	if s.development != nil {
		delete(s.development, from)
		s.development[to] = true
	}
	return nil
}

func (s *Store) mutablePath(name string) bool {
	if _, ok := s.allowed[name]; !ok {
		return false
	}
	return s.development != nil && s.development[name] && s.canCreate(name)
}

func (s *Store) safeDestination(name string) bool {
	if _, ok := s.allowed[name]; ok && !s.development[name] {
		return false
	}
	if _, err := validateName(name); err != nil || !sourcePath(name) {
		return false
	}
	if s.scope != "" && s.scope != "." && name != s.scope && !strings.HasPrefix(name, s.scope+"/") {
		return false
	}
	return s.development != nil && s.canCreate(name)
}

// Recycle atomically moves a granted writable file into a private per-project
// recovery area. The returned token is safe to display and is required for
// RestoreRecycled. It never recursively removes or overwrites anything.
func (s *Store) Recycle(ctx context.Context, name, expectedSHA256 string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || s.closed || !s.mutablePath(name) || expectedSHA256 == "" {
		return "", ErrUnauthorized
	}
	src, err := s.parent(name)
	if err != nil {
		return "", err
	}
	defer src.Close()
	body, hash, st, err := readAt(int(src.Fd()), filepath.Base(name))
	if err != nil || hash != expectedSHA256 || Sensitive(body) {
		return "", ErrConflict
	}
	recycle, err := s.openRecycleRoot()
	if err != nil {
		return "", err
	}
	defer recycle.Close()
	token, itemDir, err := s.newRecycleItem(recycle)
	if err != nil {
		return "", err
	}
	defer itemDir.Close()
	cleanup := true
	defer func() {
		if cleanup {
			s.cleanupRecycleItem(recycle, token, itemDir)
		}
	}()
	meta, _ := json.Marshal(recycleMeta{Path: name, Hash: hash})
	if err := writeAtNoFollow(int(itemDir.Fd()), "meta", meta); err != nil {
		return "", ErrInvalidFile
	}
	if ctx.Err() != nil || !s.stillParent(name, src) || s.syncParent(itemDir) != nil || s.syncParent(recycle) != nil {
		return "", ErrConflict
	}
	if err := renameNoReplace(int(src.Fd()), filepath.Base(name), int(itemDir.Fd()), "body"); err != nil {
		return "", ErrConflict
	}
	// From this point the source inode is in the recovery area. Any later
	// failure must leave the item intact for manual recovery.
	cleanup = false
	if e := s.verifyMove(src, filepath.Base(name), itemDir, "body", st, hash); e != nil {
		if e == ErrConflict {
			cleanup = true
			return "", e
		}
		return token, e
	}
	if ctx.Err() != nil || s.syncParent(itemDir) != nil || s.syncParent(src) != nil || !s.stillParent(name, src) {
		s.closed = true
		return token, ErrUnconfirmed
	}
	delete(s.allowed, name)
	if s.development != nil {
		delete(s.development, name)
	}
	return token, nil
}

// RestoreRecycled restores one token to its original path after rechecking
// the current grant and ignore/scope policy. It refuses an occupied target and
// verifies the archived file's digest before the atomic move.
func (s *Store) RestoreRecycled(ctx context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || s.closed || !validToken(token) {
		return ErrUnauthorized
	}
	recycle, err := s.openRecycleRoot()
	if err != nil {
		return ErrRecycleMissing
	}
	defer recycle.Close()
	itemDir, err := openRecycleItem(recycle, token)
	if err != nil {
		return ErrRecycleMissing
	}
	defer itemDir.Close()
	metaBytes, err := readAtNoFollow(int(itemDir.Fd()), "meta", 4096)
	if err != nil {
		return ErrRecycleMissing
	}
	var meta recycleMeta
	if json.Unmarshal(metaBytes, &meta) != nil || meta.Hash == "" || !s.safeDestination(meta.Path) {
		return ErrUnauthorized
	}
	var made []createdParent
	keep := false
	if s.allowParents {
		made, err = s.ensureParents(meta.Path)
		defer func() {
			if !keep {
				s.removeCreatedParents(made)
			}
		}()
		if err != nil || !s.safeDestination(meta.Path) {
			return ErrUnauthorized
		}
	}
	dst, err := s.parent(meta.Path)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, hash, st, err := readAt(int(itemDir.Fd()), "body")
	if err != nil || hash != meta.Hash || !st.Mode().IsRegular() {
		return ErrConflict
	}
	var present unix.Stat_t
	if unix.Fstatat(int(dst.Fd()), filepath.Base(meta.Path), &present, unix.AT_SYMLINK_NOFOLLOW) == nil {
		return ErrDestination
	}
	if ctx.Err() != nil || !s.stillParent(meta.Path, dst) {
		return ErrConflict
	}
	if err := renameNoReplace(int(itemDir.Fd()), "body", int(dst.Fd()), filepath.Base(meta.Path)); err != nil {
		return ErrConflict
	}
	if e := s.verifyMove(itemDir, "body", dst, filepath.Base(meta.Path), st, hash); e != nil {
		return e
	}
	keep = true
	if ctx.Err() != nil || s.syncParent(itemDir) != nil || s.syncParent(dst) != nil || !s.stillParent(meta.Path, dst) {
		s.closed = true
		return ErrUnconfirmed
	}
	_ = unix.Unlinkat(int(itemDir.Fd()), "meta", 0)
	_ = unix.Unlinkat(int(recycle.Fd()), token, unix.AT_REMOVEDIR)
	s.allowed[meta.Path] = struct{}{}
	if s.development != nil {
		s.development[meta.Path] = true
	}
	return nil
}

// Re-read the moved inode before acknowledging success. If an editor won
// the race, put its file back without overwriting a newly created source.
func (s *Store) verifyMove(src *os.File, from string, dst *os.File, to string, before os.FileInfo, hash string) error {
	_, actual, after, e := readAt(int(dst.Fd()), to)
	if e == nil && os.SameFile(before, after) && actual == hash {
		return nil
	}
	if renameNoReplace(int(dst.Fd()), to, int(src.Fd()), from) == nil && s.syncParent(src) == nil && s.syncParent(dst) == nil {
		return ErrConflict
	}
	s.closed = true
	return ErrUnconfirmed
}

// SetRecovery selects an existing, private per-project history directory,
// outside the working tree. Cross-volume moves are never emulated by deletion.
func (s *Store) SetRecovery(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recovery = dir
}
func (s *Store) openRecycleRoot() (*os.File, error) {
	path, err := filepath.EvalSymlinks(s.recovery)
	if !s.rootOK() || err != nil || path != s.recovery || !filepath.IsAbs(path) || path == s.root || strings.HasPrefix(path, s.root+"/") {
		return nil, ErrInvalidFile
	}
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrInvalidFile
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint64(st.Dev) != s.rootID.dev || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, ErrInvalidFile
	}
	if err := unix.Mkdirat(fd, recycleDirName, 0700); err != nil && err != unix.EEXIST {
		unix.Close(fd)
		return nil, ErrInvalidFile
	}
	if unix.Fsync(fd) != nil {
		unix.Close(fd)
		return nil, ErrInvalidFile
	}
	rfd, err := unix.Openat(fd, recycleDirName, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	unix.Close(fd)
	if err != nil {
		return nil, ErrInvalidFile
	}
	if unix.Fstat(rfd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
		unix.Close(rfd)
		return nil, ErrInvalidFile
	}
	return os.NewFile(uintptr(rfd), recycleDirName), nil
}

func (s *Store) newRecycleItem(parent *os.File) (string, *os.File, error) {
	for tries := 0; tries < 8; tries++ {
		token, err := randomToken()
		if err != nil {
			return "", nil, ErrInvalidFile
		}
		if err := unix.Mkdirat(int(parent.Fd()), token, 0700); err == unix.EEXIST {
			continue
		} else if err != nil {
			return "", nil, ErrConflict
		}
		fd, err := unix.Openat(int(parent.Fd()), token, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Unlinkat(int(parent.Fd()), token, unix.AT_REMOVEDIR)
			return "", nil, ErrInvalidFile
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
			unix.Close(fd)
			_ = unix.Unlinkat(int(parent.Fd()), token, unix.AT_REMOVEDIR)
			return "", nil, ErrInvalidFile
		}
		return token, os.NewFile(uintptr(fd), token), nil
	}
	return "", nil, ErrConflict
}

func openRecycleItem(parent *os.File, token string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), token, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, ErrInvalidFile
	}
	return os.NewFile(uintptr(fd), token), nil
}

func writeAtNoFollow(dirfd int, name string, data []byte) error {
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func readAtNoFollow(dirfd int, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > limit {
		return nil, ErrInvalidFile
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func (s *Store) cleanupRecycleItem(parent *os.File, token string, item *os.File) {
	_ = unix.Unlinkat(int(item.Fd()), "meta", 0)
	_ = unix.Unlinkat(int(parent.Fd()), token, unix.AT_REMOVEDIR)
}

func randomToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func validToken(s string) bool {
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
