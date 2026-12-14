//go:build !linux

package main

import "os"

// Only the real Linux guest has a kernel change queue. Other platforms
// always take the full byte comparison path (including the Mac demo).
type idleLogs struct{}

func (*idleLogs) reset()                              {}
func (*idleLogs) start(snapshot, bool)                {}
func (*idleLogs) unchanged(string) bool               { return false }
func (*idleLogs) watch(string, *os.File, os.FileInfo) {}
