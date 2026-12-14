package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeaseCoversOtherProjectsAndOrderBeforeSSH(t *testing.T) {
	home := t.TempDir()
	first, err := fleetLease(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := withOrder(ctx, home, func(context.Context) error { t.Fatal("duplicate launch"); return nil }); e == nil || !strings.Contains(e.Error(), "无法独占") {
		t.Fatalf("lease was not checked first: %v", e)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := fleetLease(home)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}

func TestFleetStateIsNeverAProject(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(home, "Library", "Application Support", "ocic")
	for _, child := range []string{".", "primary", "pause-v1", "fleet-v1"} {
		root := filepath.Join(parent, child)
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		t.Chdir(root)
		if _, _, err := currentProject(home); err == nil {
			t.Fatal(child)
		}
	}
}

func TestTargetBinding(t *testing.T) {
	host := "example-secondary"
	key := "cloudcode_admin"
	if historyScope == "primary" {
		host = "example-primary"
		key = "cloudcode_admin"
	}
	if !strings.Contains(string(orderHost), host) {
		t.Fatal("mismatched order destination")
	}
	args := orderSSH(context.Background(), "/example").Args
	if args[len(args)-2] != targetAddress || !strings.Contains(strings.Join(args, " "), "/example/.ssh/"+key+" ") {
		t.Fatal("admin destination")
	}
	guest := sshArgs("test", "remote", "local")
	if guest[len(guest)-4] != targetAddress {
		t.Fatal("guest destination")
	}
}

func TestUnconfirmedLeaseSurvivesProcessLockAndRequiresOwner(t *testing.T) {
	home := t.TempDir()
	db, err := fleetLease(home)
	if err != nil {
		t.Fatal(err)
	}
	other := "primary"
	if historyScope == other {
		other = "."
	}
	if err := setOwner(db, other); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = fleetLease(home)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if previousLease(db, true, func() bool { t.Fatal("wrong target contacted"); return true }) == nil {
		t.Fatal("crossed targets")
	}
	if err := setOwner(db, historyScope); err != nil {
		t.Fatal(err)
	}
	if previousLease(db, false, nil) == nil || previousLease(db, true, func() bool { return false }) == nil || previousLease(db, false, nil) == nil {
		t.Fatal("ambiguous lease not preserved")
	}
	if err := previousLease(db, true, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := previousLease(db, false, nil); err != nil {
		t.Fatal(err)
	}
}
