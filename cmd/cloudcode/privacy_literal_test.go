package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocirpc"
)

func TestLiteralPrivacyThroughMCP(t *testing.T) {
	value := strings.Repeat("sample", 3) + "42"
	for i, pattern := range []string{
		"settings[\"password\"] = \"%s\"",
		"const apiKey = \x60%s\x60",
		"password = \"\"\"%s\"\"\"",
		"DB_PASSWORD = '''\n%s\n'''",
		"  access_token: %s",
		"password: |-\n  %s",
	} {
		body := strings.ReplaceAll(pattern, "%s", value)
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "config.py"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		store, err := ocifiles.Open(root, []string{"config.py"})
		if err != nil {
			t.Fatal(err)
		}
		files := liveStore{context.Background(), store, nil}
		var in, out bytes.Buffer
		enc := json.NewEncoder(&in)
		type obj = map[string]any
		for _, v := range []obj{
			{"id": 1, "method": "initialize", "params": obj{"protocolVersion": "2025-11-25"}},
			{"method": "notifications/initialized", "params": obj{}},
			{"id": 2, "method": "tools/call", "params": obj{"name": "mac_read", "arguments": obj{"path": "config.py"}}},
			{"id": 3, "method": "tools/call", "params": obj{"name": "mac_search", "arguments": obj{"query": "sample"}}},
			{"id": 4, "method": "tools/call", "params": obj{"name": "mac_list", "arguments": obj{}}},
		} {
			v["jsonrpc"] = "2.0"
			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}
		}
		err = ocirpc.Run(&in, &out, files, false)
		store.Close()
		if err != nil || strings.Count(out.String(), "\n") != 4 || !strings.Contains(out.String(), "\"isError\":true") || strings.Contains(out.String(), value) || strings.Contains(out.String(), "config.py") || strings.Contains(out.String(), "\"error\":") {
			t.Errorf("case %d: bad protocol response or disclosure", i)
		}
	}
}
