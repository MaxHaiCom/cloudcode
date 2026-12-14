// Package ocihistory stores a single project's encrypted session state locally.
//
// The store is deliberately opaque to the transport layer. A lock is held for
// the lifetime of a Store, so a project cannot be opened by two writers at
// once. This does not protect against a privileged process or whole-disk
// rollback.
package ocihistory

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ociexchange"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	maxStateSize = 32 << 20
	keySize      = 32
	fileMode     = 0o600
	dirMode      = 0o700
)

var (
	ErrClosed       = errors.New("history store is closed")
	ErrConflict     = errors.New("history revision conflict")
	ErrCorrupt      = errors.New("history store is corrupt")
	ErrInvalid      = errors.New("invalid history store")
	ErrEmpty        = errors.New("history data is empty")
	ErrMissingIndex = errors.New("历史索引缺失，已阻止新写入。请先保留原目录，再用 cloudcode sessions --previous 核对本机恢复副本")
)

var projectPattern = regexp.MustCompile("^[0-9a-f]{64}$")

type Store struct {
	mu       sync.Mutex
	dir      string
	anchor   *os.File
	previous [32]byte
	project  string
	lockFile *os.File
	key      []byte
	closed   bool
	blocked  bool
	backup   string
}

// Open creates or opens a private project store and acquires its non-blocking
// process lock. baseDir must be absolute and private to the current user.
func Open(baseDir, projectID string) (*Store, error) {
	return openStore(baseDir, projectID, false)
}
func openStore(baseDir, projectID string, recovery bool) (*Store, error) {
	if !filepath.IsAbs(baseDir) || !projectPattern.MatchString(projectID) {
		return nil, ErrInvalid
	}
	if recovery {
		if _, e := os.Lstat(baseDir); e != nil {
			return nil, ErrNoBackup
		}
	}
	canonical, err := prepareDir(baseDir)
	if err != nil {
		return nil, err
	}
	anchor, e := os.OpenFile(canonical, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrInvalid
	}
	ok := false
	defer func() {
		if !ok {
			anchor.Close()
		}
	}()
	fd, e := unix.Openat(int(anchor.Fd()), ".lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrInvalid
	}
	lock := os.NewFile(uintptr(fd), ".lock")
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	s := &Store{dir: canonical, project: projectID, lockFile: lock, anchor: anchor}
	if !s.pinned() {
		return nil, ErrInvalid
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, ErrConflict
	}
	pending, e := s.pendingName()
	if e != nil {
		return nil, e
	}
	has, e := HasState(canonical)
	if e != nil && !(recovery && errors.Is(e, ErrMissingIndex)) {
		return nil, e
	}
	if !s.pinned() {
		return nil, ErrConflict
	}
	if recovery || pending != "" {
		s.key, e = s.readPrivate(".key", keySize)
		if e != nil || len(s.key) != keySize {
			return nil, ErrNoBackup
		}
	} else {
		s.key, e = s.loadOrCreateKey()
	}
	if e != nil {
		return nil, e
	}
	if pending != "" {
		if recovery || !has || s.reconcile(pending) != nil {
			return nil, ErrPending
		}
	}
	ok = true
	return s, nil
}

func (s *Store) pinned() bool {
	a, e := s.anchor.Stat()
	b, e2 := os.Lstat(s.dir)
	return e == nil && e2 == nil && os.SameFile(a, b) && a.IsDir() && a.Mode().Perm() == 0700 && owned(a, false) && checkRegularPrivate(filepath.Join(s.dir, ".lock"), s.lockFile, fileMode) == nil
}

func prepareDir(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(path, dirMode); err != nil {
			return "", ErrInvalid
		}
		info, err = os.Lstat(path)
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != dirMode {
		return "", ErrInvalid
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", ErrInvalid
	}
	realInfo, err := os.Stat(real)
	if err != nil || !realInfo.IsDir() || realInfo.Mode().Perm() != dirMode || !os.SameFile(info, realInfo) || !owned(realInfo, false) {
		return "", ErrInvalid
	}
	return real, nil
}

func checkRegularPrivate(path string, file *os.File, expected os.FileMode) error {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != expected {
		return ErrInvalid
	}
	lstat, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, lstat) || !owned(info, true) || lstat.Mode()&os.ModeSymlink != 0 || !lstat.Mode().IsRegular() || lstat.Mode().Perm() != expected {
		return ErrInvalid
	}
	return nil
}

func owned(st os.FileInfo, regular bool) bool {
	v, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(v.Uid) == os.Geteuid() && (!regular || v.Nlink == 1)
}
func (s *Store) readPrivate(name string, max int64) ([]byte, error) {
	fd, e := unix.Openat(int(s.anchor.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if checkRegularPrivate(filepath.Join(s.dir, name), f, fileMode) != nil {
		return nil, ErrCorrupt
	}
	st, e := f.Stat()
	if e != nil || st.Size() < 0 || st.Size() > max {
		return nil, ErrCorrupt
	}
	b := make([]byte, int(st.Size()))
	if _, e = io.ReadFull(f, b); e != nil {
		return nil, ErrCorrupt
	}
	after, e := f.Stat()
	if e != nil || after.Size() != st.Size() || after.ModTime() != st.ModTime() || checkRegularPrivate(filepath.Join(s.dir, name), f, fileMode) != nil {
		return nil, ErrCorrupt
	}
	return b, nil
}
func (s *Store) loadOrCreateKey() ([]byte, error) {
	b, e := s.readPrivate(".key", keySize)
	if e == nil && len(b) == keySize {
		return b, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return nil, ErrCorrupt
	}
	var stat unix.Stat_t
	if unix.Fstatat(int(s.anchor.Fd()), ".state", &stat, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return nil, ErrCorrupt
	}
	key := make([]byte, keySize)
	if _, e = rand.Read(key); e != nil {
		return nil, ErrInvalid
	}
	if e = s.atomicWrite(".key", key, false); e != nil {
		return nil, e
	}
	return key, nil
}

func (s *Store) cipher() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalid
	}
	return aead, nil
}

// HasState never initializes an empty project or replaces a missing key.
// Prior releases have no initialized marker, but a page also proves prior use.
func HasState(dir string) (bool, error) {
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != dirMode || !owned(st, false) {
		return false, ErrInvalid
	}
	d, e := os.OpenFile(dir, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if e != nil {
		return false, ErrInvalid
	}
	defer d.Close()
	if info, e := d.Stat(); e != nil || !os.SameFile(info, st) {
		return false, ErrConflict
	}
	var state unix.Stat_t
	e = unix.Fstatat(int(d.Fd()), ".state", &state, unix.AT_SYMLINK_NOFOLLOW)
	if e == nil {
		return true, nil
	}
	if e != unix.ENOENT {
		return false, ErrInvalid
	}
	for {
		names, err := d.Readdirnames(64)
		for _, name := range names {
			if name == ".initialized" || name == ".previous" || strings.HasPrefix(name, ".page-") || strings.HasPrefix(name, txPrefix) {
				return false, ErrMissingIndex
			}
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, ErrInvalid
		}
	}
}

func (s *Store) readState() ([]byte, string, error) {
	if s.blocked {
		return nil, "", ErrPending
	}
	if !s.pinned() {
		return nil, "", ErrConflict
	}
	key, e := s.readPrivate(".key", keySize)
	if e != nil || !bytes.Equal(key, s.key) {
		return nil, "", ErrCorrupt
	}
	raw, err := s.readPrivate(".state", maxStateSize+64)
	if errors.Is(err, os.ErrNotExist) {
		exists, e := HasState(s.dir)
		if e != nil {
			return nil, "", e
		}
		if exists || !s.pinned() || s.previous != ([32]byte{}) {
			return nil, "", ErrConflict
		}
		return nil, "", nil
	}
	if err != nil {
		return nil, "", ErrCorrupt
	}
	s.previous = sha256.Sum256(raw)
	plain, err := s.decryptState(raw)
	if err != nil {
		return nil, "", err
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(plain))
	return plain, sum, nil
}

func (s *Store) Load() ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, "", ErrClosed
	}
	data, rev, err := s.readState()
	if err != nil {
		return nil, "", err
	}
	// readState decrypts into a fresh buffer. No plaintext is held by Store.
	return data, rev, nil
}

func (s *Store) Save(expectedRevision string, data []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrClosed
	}
	if len(data) == 0 {
		return "", ErrEmpty
	}
	if len(data) > maxStateSize {
		return "", ErrInvalid
	}
	_, current, err := s.readState()
	if err != nil {
		return "", err
	}
	if current != expectedRevision {
		return "", ErrConflict
	}
	aead, err := s.cipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", ErrInvalid
	}
	raw := aead.Seal(nonce, nonce, data, []byte(s.project))
	var marker unix.Stat_t
	e := unix.Fstatat(int(s.anchor.Fd()), ".initialized", &marker, unix.AT_SYMLINK_NOFOLLOW)
	if e != unix.ENOENT && (e != nil || marker.Mode&unix.S_IFMT != unix.S_IFREG || marker.Nlink != 1 || int(marker.Uid) != os.Geteuid()) {
		return "", ErrInvalid
	}
	if err := s.atomicWrite(".state", raw, current != ""); err != nil {
		return "", err
	}
	s.previous = sha256.Sum256(raw)
	if current == "" {
		if e := s.atomicWrite(".previous", raw, false); e != nil {
			return "", e
		}
		s.backup = fmt.Sprintf("%x", s.previous)
	}
	if e == unix.ENOENT {
		if e = s.atomicWrite(".initialized", []byte("1"), false); e != nil {
			return "", e
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// Never replace a key, a new state, or an externally changed ciphertext.
func (s *Store) atomicWrite(name string, data []byte, existing bool) error {
	if !s.pinned() {
		return ErrConflict
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return ErrInvalid
	}
	tmp := fmt.Sprintf(".draft-%x", nonce)
	dir := int(s.anchor.Fd())
	fd, e := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrInvalid
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	cleanup := true
	defer func() {
		if cleanup {
			unix.Unlinkat(dir, tmp, 0)
		}
	}()
	if _, e := f.Write(data); e != nil || f.Sync() != nil {
		return ErrInvalid
	}
	if !s.pinned() {
		return ErrConflict
	}
	if existing {
		if name != ".state" {
			return ErrInvalid
		}
		pending, err := s.stage(tmp, data)
		if err != nil {
			return err
		}
		cleanup = false
		s.blocked = true
		if s.anchor.Sync() != nil || !s.pinned() || ociexchange.Swap(dir, pending, name) != nil || s.anchor.Sync() != nil || s.reconcile(pending) != nil {
			return ErrConflict
		}
		s.blocked = false
		return nil
	} else if ociexchange.Publish(dir, tmp, name) != nil {
		return ErrConflict
	}
	cleanup = false
	if s.anchor.Sync() != nil {
		return ErrInvalid
	}
	return nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	defer s.anchor.Close()
	for i := range s.key {
		s.key[i] = 0
	}
	if err := unix.Flock(int(s.lockFile.Fd()), unix.LOCK_UN); err != nil {
		_ = s.lockFile.Close()
		return ErrInvalid
	}
	if err := s.lockFile.Close(); err != nil {
		return ErrInvalid
	}
	return nil
}
