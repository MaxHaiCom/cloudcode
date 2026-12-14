//go:build ocic_web

package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestBrowserSignInDependencies(t *testing.T) {
	for _, host := range []string{"hcaptcha.com", "js.hcaptcha.com", "newassets.hcaptcha.com", "a-b.c.hcaptcha.com", "assets-proxy.anthropic.com", "s-cdn.anthropic.com"} {
		if !desktopDestination(host+":443") || desktopDestination(host+":80") {
			t.Fatal(host)
		}
	}
	for _, dst := range []string{"nothcaptcha.com:443", ".hcaptcha.com:443", "hcaptcha.com.attacker.net:443", "evil..hcaptcha.com:443", "invalid-user" + "@" + "b.hcaptcha.com:443", "-a.hcaptcha.com:443", "a-.hcaptcha.com:443", "evil.com:80/.hcaptcha.com:443", "assets-proxy.anthropic.com.attacker.net:443", "assets-proxy.anthropic.com:444", "*.anthropic.com:443", strings.Repeat("a", 64) + ".hcaptcha.com:443"} {
		if desktopDestination(dst) {
			t.Fatal(dst)
		}
	}
}
func TestDesktopPolicy(t *testing.T) {
	if socketPath != "/run/ociwebgate/connect.sock" {
		t.Fatal("desktop socket")
	}
	for addr, ok := range map[string]bool{"api.ipify.org:443": true, "claude.ai:443": true, "claude.ai:444": false, "accounts.google.com:443": true, "accounts.google.com.attacker.net:443": false, "169.254.169.254:443": false, "localhost:443": false, "file:///tmp/": false, "accounts.google.com@evil.example:443": false} {
		_, e := authority(bufio.NewReader(strings.NewReader("CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n")))
		if (e == nil) != ok {
			t.Fatalf("wrong permission: %s", addr)
		}
	}
}
