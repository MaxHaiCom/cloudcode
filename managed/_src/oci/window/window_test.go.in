package main

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestWindowCompletion(t *testing.T) {
	if !windowCompleted(false, nil, "WINDOW_CLOSED\n") || !windowCompleted(true, nil, "WINDOW_OK\n") ||
		windowCompleted(false, nil, "") || windowCompleted(true, nil, "WINDOW_CLOSED\n") ||
		windowCompleted(false, io.EOF, "WINDOW_CLOSED\n") || windowCompleted(false, nil, "WINDOW_OK\n") {
		t.Fatal("closing a window must not be mistaken for a successful check")
	}
}

func TestWindowBoundary(t *testing.T) {
	for _, v := range []struct {
		mode                  string
		native, firefox, test bool
		remote                string
	}{
		{"view", false, false, false, "view"}, {"check", false, false, false, "check"},
		{"login", false, false, false, "login"}, {"window", true, false, false, "view"},
		{"window-check", true, false, true, "check"}, {"firefox", true, true, false, "view"},
		{"firefox-check", true, true, true, "check"},
	} {
		native, fx, test := windowMode(v.mode)
		if native != v.native || fx != v.firefox || test != v.test {
			t.Fatal(v.mode)
		}
		cmd := webCommand(context.Background(), "/home/not-a-user", v.mode)
		remote := cmd.Args[len(cmd.Args)-1]
		pin, path := webPin, webPath
		if v.firefox {
			pin, path = firefoxPin, firefoxPath
		}
		if !strings.HasSuffix(remote, " "+path+" "+v.remote) || !strings.Contains(remote, " = "+pin+" &&") || len(pin) != 64 {
			t.Fatal("incorrect browser target", v.mode)
		}
	}
	for _, args := range [][]string{{"browser", "window-check"}, {"browser", "firefox-check"}, {"browser", "firefox", "login"}, {"browser", "window", "view"}, {"browser", "window", "check", "other"}, {"browser", "http://localhost"}} {
		if webEntry(args) != errArgs {
			t.Fatal("unexpected route", args)
		}
	}
}
