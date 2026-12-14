package ocirpc

import (
	"encoding/json"
	"testing"
)

func TestMacActionsAreExplicit(t *testing.T) {
	invoked := 0
	fn := func() (any, error) { invoked++; return map[string]any{"ok": true}, nil }
	a := Actions{Test: fn, Git: fn}
	if len(tools(false, false, false, a)) != len(tools(false, false, false))+2 {
		t.Fatal("tool count")
	}
	for _, name := range []string{"mac_git_status", "mac_test"} {
		req := json.RawMessage(`{"name":"` + name + `"}`)
		if _, e := sessionCall(req, nil, false, false); e == nil {
			t.Fatal("enabled by default")
		}
		for _, bad := range []string{`null`, `{"path":"."}`, `{"args":[]}`, `{"command":"/bin/sh"}`} {
			req := json.RawMessage(`{"name":"` + name + `","arguments":` + bad + `}`)
			if _, e := sessionCall(req, nil, false, false, a); e == nil {
				t.Fatal("accepted argument", bad)
			}
		}
		if _, e := sessionCall(req, nil, false, false, a); e != nil {
			t.Fatal(e)
		}
	}
	if invoked != 2 {
		t.Fatal(invoked)
	}
}
