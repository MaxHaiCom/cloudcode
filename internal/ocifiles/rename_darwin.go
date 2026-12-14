//go:build darwin && cgo

package ocifiles

/*
#include <errno.h>
#include <stdlib.h>
#define RENAME_EXCL 0x00000004
extern int renameatx_np(int, const char *, int, const char *, unsigned int);
*/
import "C"
import "unsafe"

func renameNoReplace(srcFD int, src string, dstFD int, dst string) error {
	a, b := C.CString(src), C.CString(dst)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	rc, err := C.renameatx_np(C.int(srcFD), a, C.int(dstFD), b, C.RENAME_EXCL)
	if rc != 0 {
		return err
	}
	return nil
}
