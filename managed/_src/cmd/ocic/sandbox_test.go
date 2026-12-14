//go:build integration

package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestSandboxPTY(t *testing.T) {
	runner := os.Getenv("OCIC_PTY_RUNNER")
	if runner == "" {
		t.Fatal("OCIC_PTY_RUNNER required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	if e := probeHost(ctx, func(socket string) error {
		p := exec.CommandContext(ctx, "python3", "-IB", runner, socket)
		p.Stdout = os.Stdout
		p.Stderr = os.Stderr
		return p.Run()
	}); e != nil {
		t.Fatal(e)
	}
}
