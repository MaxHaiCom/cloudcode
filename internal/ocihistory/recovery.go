package ocihistory

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/MaxHaiCom/cloudcode/internal/ociexchange"
	"golang.org/x/sys/unix"
)

const txPrefix = ".ocihistory-tx-"
const absent = "none"

var (
	ErrPending  = fmt.Errorf("%w，历史交换记录与文件不一致。已保留全部版本，请先核对原目录", ErrConflict)
	ErrNoBackup = errors.New("没有可用的本机恢复副本或原密钥")
	ErrExists   = errors.New("当前历史索引仍存在，拒绝覆盖。请先运行 cloudcode sessions --verify")
)

func (s *Store) decryptState(raw []byte) ([]byte, error) {
	a, e := s.cipher()
	if e != nil || len(raw) <= a.NonceSize() {
		return nil, ErrCorrupt
	}
	plain, e := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte(s.project))
	if e != nil || len(plain) == 0 || len(plain) > maxStateSize {
		return nil, ErrCorrupt
	}
	return plain, nil
}

func (s *Store) pendingName() (string, error) {
	var name string
	for {
		names, err := s.anchor.Readdirnames(64)
		for _, n := range names {
			if !strings.HasPrefix(strings.ToLower(n), ".ocihistory-") {
				continue
			}
			// Pre-0.9 leftovers may hold a displaced file. Never guess which.
			if name != "" || !strings.HasPrefix(n, txPrefix) {
				return "", ErrPending
			}
			name = n
		}
		if err == io.EOF {
			return name, nil
		}
		if err != nil {
			return "", ErrInvalid
		}
	}
}

// Hash large ciphertext files without keeping another snapshot in memory.
func (s *Store) fingerprint(name string) (string, error) {
	fd, e := unix.Openat(int(s.anchor.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e == unix.ENOENT {
		return absent, nil
	}
	if e != nil {
		return "", ErrInvalid
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	path := filepath.Join(s.dir, name)
	st, e := f.Stat()
	if e != nil || st.Size() <= 0 || st.Size() > maxStateSize+64 || checkRegularPrivate(path, f, fileMode) != nil {
		return "", ErrCorrupt
	}
	h := sha256.New()
	n, e := io.CopyN(h, f, st.Size())
	after, err := f.Stat()
	if e != nil || err != nil || n != st.Size() || after.Size() != n || after.ModTime() != st.ModTime() || checkRegularPrivate(path, f, fileMode) != nil {
		return "", ErrCorrupt
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// The transaction name travels with the candidate, then with the displaced
// file. No second journal write is needed between the atomic exchanges.
func (s *Store) intent(old, next, prior string) string {
	body := txPrefix + old + "-" + next + "-" + prior
	mac := hmac.New(sha256.New, s.key)
	fmt.Fprintf(mac, "cloudcode/history/swap/v1/%s/%s", s.project, body)
	return fmt.Sprintf("%s-%x", body, mac.Sum(nil)[:16])
}

func (s *Store) sameKey() bool {
	key, e := s.readPrivate(".key", keySize)
	return e == nil && bytes.Equal(key, s.key)
}

func (s *Store) stage(tmp string, data []byte) (string, error) {
	if !s.pinned() || !s.sameKey() {
		return "", ErrConflict
	}
	prior, e := s.fingerprint(".previous")
	if e != nil {
		return "", e
	}
	if s.backup != "" && s.backup != prior {
		return "", ErrConflict
	}
	if s.backup == "" && prior != absent {
		raw, e := s.readPrivate(".previous", maxStateSize+64)
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != prior {
			return "", ErrCorrupt
		}
		if _, e = s.decryptState(raw); e != nil {
			return "", e
		}
	}
	name := s.intent(fmt.Sprintf("%x", s.previous), fmt.Sprintf("%x", sha256.Sum256(data)), prior)
	if ociexchange.Publish(int(s.anchor.Fd()), tmp, name) != nil {
		return "", ErrConflict
	}
	return name, nil
}

func (s *Store) reconcile(name string) error {
	parts := strings.Split(strings.TrimPrefix(name, txPrefix), "-")
	if len(parts) != 4 {
		return ErrPending
	}
	old, next, prior := parts[0], parts[1], parts[2]
	if !projectPattern.MatchString(old) || !projectPattern.MatchString(next) || old == next ||
		prior != absent && !projectPattern.MatchString(prior) ||
		!hmac.Equal([]byte(name), []byte(s.intent(old, next, prior))) {
		return ErrPending
	}
	dir := int(s.anchor.Fd())
	for i := 0; i < 3; i++ {
		if !s.pinned() || !s.sameKey() {
			return ErrPending
		}
		current, a := s.fingerprint(".state")
		backup, b := s.fingerprint(".previous")
		pending, c := s.fingerprint(name)
		if a != nil || b != nil || c != nil || pending == absent {
			return ErrPending
		}
		switch {
		case current == old && pending == next && backup == prior:
			// Finish the authenticated, durable intent on reopen. Never drop
			// the last complete checkpoint just because its ACK was lost.
			if s.blocked || i != 0 {
				return ErrPending
			}
			raw, err := s.readPrivate(name, maxStateSize+64)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != next {
				return ErrPending
			}
			if _, err = s.decryptState(raw); err != nil {
				return ErrPending
			}
			if ociexchange.Swap(dir, name, ".state") != nil || s.anchor.Sync() != nil {
				return ErrPending
			}
			continue
		case current == next && backup == old && pending == prior:
			// Rotation is already durable. Only the retired backup remains.
		case current == next && pending == old && backup == prior:
			if prior == absent {
				if ociexchange.Publish(dir, name, ".previous") != nil || s.anchor.Sync() != nil {
					return ErrPending
				}
				s.backup = old
				return nil
			}
			if ociexchange.Swap(dir, name, ".previous") != nil || s.anchor.Sync() != nil {
				return ErrPending
			}
			continue
		default:
			return ErrPending
		}
		if !s.pinned() || unix.Unlinkat(dir, name, 0) != nil || s.anchor.Sync() != nil {
			return ErrPending
		}
		s.backup = backup
		return nil
	}
	return ErrPending
}

// Previous holds the project lock across page validation and the optional
// exclusive publication. Never re-create a key or overwrite a damaged index.
func Previous(dir, id string, restore bool, check func(*Store, []byte) error) error {
	if check == nil {
		return ErrInvalid
	}
	s, e := openStore(dir, id, true)
	if e != nil {
		return e
	}
	defer s.Close()
	raw, e := s.readPrivate(".previous", maxStateSize+64)
	if errors.Is(e, os.ErrNotExist) {
		return ErrNoBackup
	}
	if e != nil {
		return ErrCorrupt
	}
	plain, e := s.decryptState(raw)
	if e != nil {
		return e
	}
	if e = check(s, plain); e != nil {
		return e
	}
	hash, e := s.fingerprint(".previous")
	if e != nil || hash != fmt.Sprintf("%x", sha256.Sum256(raw)) || !s.pinned() || !s.sameKey() {
		return ErrConflict
	}
	if !restore {
		return nil
	}
	var st unix.Stat_t
	if unix.Fstatat(int(s.anchor.Fd()), ".state", &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return ErrExists
	}
	if e = s.atomicWrite(".state", raw, false); e != nil {
		return e
	}
	data, _, e := s.Load()
	if e != nil || !bytes.Equal(data, plain) {
		return ErrConflict
	}
	return nil
}
