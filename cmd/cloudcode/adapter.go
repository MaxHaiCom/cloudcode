package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

var badAdapter = errors.New("本机 MCP 已变更、超过 256 MiB 或无法验证")

func adapterHash(path string, pin os.FileInfo) (string, error) {
	if pin == nil || !pin.Mode().IsRegular() || pin.Size() <= 0 || pin.Size() > 256<<20 {
		return "", badAdapter
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", badAdapter
	}
	defer f.Close()
	same := func() bool {
		st, e := f.Stat()
		return e == nil && os.SameFile(st, pin) && st.Mode() == pin.Mode() && st.Size() == pin.Size() && st.ModTime().Equal(pin.ModTime()) && st.Sys().(*syscall.Stat_t).Nlink == 1
	}
	if !same() {
		return "", badAdapter
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, pin.Size()+1)); e != nil || n != pin.Size() || !same() {
		return "", badAdapter
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
