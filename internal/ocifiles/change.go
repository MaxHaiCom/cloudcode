package ocifiles

import (
	"context"
	"os"
	"path/filepath"
)

// Stamp binds the checkpoint to both the original workspace and the exact
// inode that will be published. A replacement with identical bytes is stale.
type Stamp struct {
	RootDev, RootIno, Dev, Ino uint64
	Modified                   int64
	Mode                       uint32
}

// Change contains a preimage and the expected identity of a future write.
// It never asserts that the write completed.
type Change struct {
	Path     string
	Created  bool
	Before   []byte
	After    string
	File     Stamp
	Source   Stamp
	Restores Stamp // only set by a verified, local undo
}

func (s *Store) stamp(st os.FileInfo) Stamp {
	id := fileIDFromInfo(st)
	return Stamp{s.rootID.dev, s.rootID.ino, id.dev, id.ino, st.ModTime().UnixNano(), uint32(st.Mode())}
}

// The callback runs with the file store locked and must not reenter it.
func (s *Store) BeforeWrite(record func(Change) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.before = record
}

// ReadChange is only used by the Mac's explicit, offline diff command.
func (s *Store) ReadChange(c Change) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrClosed
	}
	if _, ok := s.allowed[c.Path]; !ok {
		return "", ErrUnauthorized
	}
	dir, e := s.parent(c.Path)
	if e != nil {
		return "", ErrConflict
	}
	defer dir.Close()
	b, h, st, e := readAt(int(dir.Fd()), filepath.Base(c.Path))
	if e != nil || h != c.After || s.stamp(st) != c.File || !s.stillParent(c.Path, dir) {
		return "", ErrConflict
	}
	return b, nil
}

// Restore is a new compare-and-swap write, including a fresh reverse backup.
// Creation is deliberately not mapped to an unlink.
func (s *Store) Restore(ctx context.Context, c Change) error {
	if c.Created || len(c.After) != 64 {
		return ErrUnauthorized
	}
	_, e := s.write(ctx, c.Path, c.After, string(c.Before), &c.File)
	return e
}
