package main

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func hostReady() bool {
	dir, err := os.Lstat(filepath.Dir(socketPath))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0750 || os.Geteuid() == 0 || os.Getegid() == 0 {
		return false
	}
	st, ok := dir.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Gid == uint32(os.Getegid())
}
func peerOK(c *net.UnixConn, uid uint32) bool {
	fd, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = fd.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = e == nil && cred != nil && cred.Uid == uid
	})
	return ok && err == nil
}
