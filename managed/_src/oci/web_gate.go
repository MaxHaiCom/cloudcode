//go:build ocic_web

package main

import "strings"

func init() {
	socketPath = "/run/ociwebgate/connect.sock"
	browserHost = desktopDestination
}

func desktopDestination(dst string) bool {
	switch dst {
	case "api.ipify.org:443", "checkip.amazonaws.com:443",
		"www.claude.ai:443", "www.anthropic.com:443", "anthropic.com:443",
		"assets-proxy.anthropic.com:443", "s-cdn.anthropic.com:443",
		"www.claudeusercontent.com:443", // Claude web document previews
		"cdn.claude.ai:443", "assets.claude.ai:443", "auth.claude.com:443",
		"auth.anthropic.com:443", "console.anthropic.com:443",
		"challenges.cloudflare.com:443", "accounts.google.com:443",
		"accounts.gstatic.com:443", "www.gstatic.com:443", "ssl.gstatic.com:443",
		"fonts.gstatic.com:443", "fonts.googleapis.com:443":
		return true
	}
	// The official sign-in page uses region-dependent hCaptcha subdomains.
	// Validate every label as well as the boundary, not a substring.
	host, ok := strings.CutSuffix(dst, ":443")
	if !ok || len(host) > 253 || !(host == "hcaptcha.com" || strings.HasSuffix(host, ".hcaptcha.com")) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
