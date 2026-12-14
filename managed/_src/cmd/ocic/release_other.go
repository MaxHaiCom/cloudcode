//go:build !darwin

package main

import "os"

// Release tooling belongs only to the Mac. The isolated guest has no
// administrative updater, embedded trust policy or management SSH client.
func release(mode string) error      { return errArgs }
func sessionLock() (*os.File, error) { return nil, errArgs }
