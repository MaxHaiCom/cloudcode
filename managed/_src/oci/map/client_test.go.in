package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDirectReceipt(t *testing.T) {
	for _, v := range []struct {
		test   bool
		stream string
		ok     bool
	}{
		{false, "[\"closed\"]\n", false},
		{false, "[\"ack\"]\n[\"closed\"]\n", true},
		{false, "[\"ack\"]\n[\"proof\"]\n", false},
		{false, "[\"ack\"]\n[\"closed\"]\n[\"ack\"]\n", false},
		{true, "[\"ack\"]\n[\"verified\"]\n", false},
		{true, "[\"ack\"]\n[\"proof\"]\n[\"verified\"]\n", true},
		{true, "[\"ack\"]\n[\"closed\"]\n", false},
	} {
		var dst bytes.Buffer
		out := &events{dest: &dst, check: v.test}
		var err error
		for _, b := range []byte(v.stream) {
			if _, err = out.Write([]byte{b}); err != nil {
				break
			}
		}
		if (err == nil && out.done) != v.ok || strings.Contains(dst.String(), "closed") || strings.Contains(dst.String(), "verified") {
			t.Fatal(v)
		}
	}
}
func TestDedicatedApp(t *testing.T) {
	for _, test := range []bool{false, true} {
		mode, action := "map", "view"
		if test {
			mode, action = "map-check", "check"
		}
		cmd := webCommand(context.Background(), "/home/test", mode)
		a := cmd.Args[len(cmd.Args)-1]
		if !strings.HasSuffix(a, " "+appPath+" "+action) || !strings.Contains(a, " = "+appPin+" &&") || len(appPin) != 64 {
			t.Fatal(mode)
		}
		p := surfaceCommand(context.Background(), "/home/test", t.TempDir(), test)
		if p.Path != "/usr/bin/swift" || strings.Contains(strings.Join(p.Args, " "), "--check") != test {
			t.Fatal("viewer")
		}
		for _, bad := range []string{"WKWebView", "Google Chrome", "URLSession", "host-resolver-rules"} {
			if bytes.Contains(swiftSurface, []byte(bad)) {
				t.Fatal("unexpected browser dependency")
			}
		}
	}
	if webEntry([]string{"browser", "map-check"}) != errArgs || webEntry([]string{"browser", "map", "login"}) != errArgs {
		t.Fatal("unexpected mapping role")
	}
}

func TestMappedLoginLifecycle(t *testing.T) {
	tests := []struct {
		name     string
		viewErr  error
		authErr  error
		wantText string
	}{
		{"auth succeeds", nil, nil, ""},
		{"auth fails", nil, errors.New("auth"), "auth"},
		{"viewer closes", errors.New("viewer"), nil, "viewer"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			viewStarted := make(chan struct{})
			authStarted := make(chan struct{})
			got := mappedLoginWith(ctx, func() error {
				close(viewStarted)
				if test.authErr == nil && test.viewErr == nil {
					<-ctx.Done()
					return context.Canceled
				}
				return test.viewErr
			}, func() error {
				close(authStarted)
				if test.viewErr != nil && test.authErr == nil {
					<-ctx.Done()
					return context.Canceled
				}
				return test.authErr
			}, cancel)
			if test.wantText == "" {
				if got != nil {
					t.Fatalf("got %v", got)
				}
			} else if got == nil || !strings.Contains(got.Error(), test.wantText) {
				t.Fatalf("got %v, want %q", got, test.wantText)
			}
			select {
			case <-viewStarted:
			default:
				t.Fatal("viewer was not started")
			}
			select {
			case <-authStarted:
			default:
				t.Fatal("auth was not started")
			}
		})
	}
}
