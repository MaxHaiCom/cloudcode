//go:build linux

package ocifiles

import "golang.org/x/sys/unix"

func renameNoReplace(srcFD int, src string, dstFD int, dst string) error {
	return unix.Renameat2(srcFD, src, dstFD, dst, unix.RENAME_NOREPLACE)
}
