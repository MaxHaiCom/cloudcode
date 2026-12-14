package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestArmGrant(t *testing.T) {
	for _, target := range []string{"cloud", "peer-mac", "workstation", "peer-win"} {
		o, e := parse([]string{"--dev", "--arm", target})
		if e != nil || o.adapters["arm-"+target] == "" {
			t.Fatal(target)
		}
	}
	for _, args := range [][]string{{"--arm", "other"}, {"--arm", "peer-win", "--arm", "peer-win"}, {"--dev", "--read-only", "--arm", "cloud"}, {"--arm", "-oProxyCommand=xyz"}} {
		if _, e := parse(args); e == nil {
			t.Fatal("grant accepted")
		}
	}
	for _, s := range []string{`{"url":"https://example.com"}`, `{"html":"ok","click":-1}`, `{"html":"ok","profile":"default"}`, `{"html":"x","width":9999}`, `{"html":"ok"}{}`} {
		if _, e := previewInput([]byte(s)); e == nil {
			t.Fatal("field accepted")
		}
	}
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"chrome_preview","arguments":{"html":"x"}},"id":1}
{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18"},"id":2}
{"jsonrpc":"2.0","method":"tools/call","params":{"name":"shell"},"id":3}
`)
	if armServer(context.Background(), "workstation", in, &out) != nil || strings.Count(out.String(), "Unsupported request") != 2 {
		t.Fatal("MCP methods")
	}
}
func TestRFBClosed(t *testing.T) {
	for _, s := range []string{"", "RFB 003.003\n", "RFB 003.008\n\x01\x02"} {
		if rfbCheck(bytes.NewBufferString(s)) == nil {
			t.Fatal("bad rfb")
		}
	}
}
