package main

import (
	"bytes"
	"encoding/json"
	"github.com/MaxHaiCom/cloudcode/internal/engine"
	"strings"
	"testing"
)

// Public address for offline validation only. No network calls.
const endpointIP = "1.1.1.1"

func TestCredentialEnvelope(t *testing.T) {
	good := lease{endpointIP + ":8443", "proxy.example.test", "synthetic", "not-real"}
	b, _ := json.Marshal(good)
	peer := engine.Upstream{Address: good.Address, TLSName: good.TLSName}
	if u, e := parse(bytes.NewReader(b), peer); e != nil || u.Username != good.Username {
		t.Fatal("valid")
	}
	for _, v := range []string{"", string(b) + "{}", strings.Replace(string(b), endpointIP, "127.0.0.1", 1), strings.Replace(string(b), good.Username, "", 1), strings.Replace(string(b), good.TLSName, "", 1), strings.Replace(string(b), good.Password, `x\nheader`, 1), `{"Username":"conflict",` + string(b)[1:], strings.Repeat("x", 8193)} {
		if _, e := parse(strings.NewReader(v), peer); e == nil {
			t.Fatal("invalid upstream accepted")
		}
	}
}
