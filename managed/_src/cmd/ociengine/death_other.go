//go:build !linux

package main

import (
	"errors"
	"os/exec"
)

func tieToParent(c *exec.Cmd) { c.Err = errors.New("Linux required") }
