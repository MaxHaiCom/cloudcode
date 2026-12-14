//go:build !linux

package main

import "net"

func hostReady() bool                   { return false }
func peerOK(*net.UnixConn, uint32) bool { return false }
