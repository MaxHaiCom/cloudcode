//go:build !linux && (!darwin || !cgo)

package ocifiles

import "syscall"

func renameNoReplace(srcFD int, src string, dstFD int, dst string) error {
	return syscall.ENOTSUP
}
