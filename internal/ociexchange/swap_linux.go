package ociexchange

import "golang.org/x/sys/unix"

func Swap(fd int, a, b string) error {
	return unix.Renameat2(fd, a, fd, b, unix.RENAME_EXCHANGE)
}

func Publish(fd int, a, b string) error {
	return unix.Renameat2(fd, a, fd, b, unix.RENAME_NOREPLACE)
}
