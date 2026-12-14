package main

import (
	"os/exec"
	"syscall"
)

func tieToParent(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }
