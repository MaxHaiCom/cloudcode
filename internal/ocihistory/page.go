package ocihistory

import (
	"crypto/rand"
	"fmt"
)

// SealPage writes a new, immutable encrypted snapshot before the catalog is
// updated. A failed catalog save cannot make the old history unreadable.
func (s *Store) SealPage(data []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", ErrClosed
	}
	if !s.pinned() || len(data) == 0 || len(data) > maxStateSize {
		return "", ErrInvalid
	}
	aead, e := s.cipher()
	if e != nil {
		return "", e
	}
	var id [32]byte
	nonce := make([]byte, aead.NonceSize())
	if _, e = rand.Read(id[:]); e != nil {
		return "", e
	}
	if _, e = rand.Read(nonce); e != nil {
		return "", e
	}
	name := fmt.Sprintf("%x", id)
	raw := aead.Seal(nonce, nonce, data, []byte(s.project+"/archive/"+name))
	if e = s.atomicWrite(".page-"+name, raw, false); e != nil {
		return "", e
	}
	return name, nil
}

func (s *Store) ReadPage(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	if !s.pinned() || !projectPattern.MatchString(name) {
		return nil, ErrInvalid
	}
	raw, e := s.readPrivate(".page-"+name, maxStateSize+64)
	if e != nil {
		return nil, ErrCorrupt
	}
	aead, e := s.cipher()
	if e != nil || len(raw) <= aead.NonceSize() {
		return nil, ErrCorrupt
	}
	data, e := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(s.project+"/archive/"+name))
	if e != nil || len(data) == 0 || len(data) > maxStateSize {
		return nil, ErrCorrupt
	}
	return data, nil
}
