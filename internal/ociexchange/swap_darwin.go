//go:build darwin && cgo

package ociexchange

/*
#include <stdio.h>
#include <stdlib.h>
*/
import "C"
import "unsafe"

func Swap(fd int, a, b string) error {
	return rename(fd, a, b, C.RENAME_SWAP)
}

// Publish atomically installs a new entry without replacing any existing inode.
func Publish(fd int, a, b string) error {
	return rename(fd, a, b, C.RENAME_EXCL)
}

func rename(fd int, a, b string, flags C.uint) error {
	x, y := C.CString(a), C.CString(b)
	defer C.free(unsafe.Pointer(x))
	defer C.free(unsafe.Pointer(y))
	rc, e := C.renameatx_np(C.int(fd), x, C.int(fd), y, flags)
	if rc != 0 {
		return e
	}
	return nil
}
