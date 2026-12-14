//go:build !linux && (!darwin || !cgo)

package ociexchange

import "syscall"

// Never silently fall back to a destructive rename.
func Swap(fd int, a, b string) error    { return syscall.ENOTSUP }
func Publish(fd int, a, b string) error { return syscall.ENOTSUP }
