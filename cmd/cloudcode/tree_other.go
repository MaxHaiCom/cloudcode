//go:build !linux

package main

func supervise() error { return unsafeGuest }
func drainTree() error { return unsafeGuest }
