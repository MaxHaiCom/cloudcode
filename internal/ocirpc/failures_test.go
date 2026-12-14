package ocirpc

import (
	"encoding/json"
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"strings"
	"testing"
)

type failedWriter struct {
	*memFiles
	err error
}

func (s failedWriter) Write(string, string, string) (string, error) { return "", s.err }
func TestWriteFailurePrivacy(t *testing.T) {
	for _, v := range []struct {
		e    error
		code string
	}{
		{ocifiles.ErrUnauthorized, "unauthorized"},
		{ocifiles.ErrSensitive, "privacy_block"},
		{ocifiles.ErrConflict, "conflict"},
		{ocifiles.ErrInvalidFile, "invalid_file"},
		{ocifiles.ErrUnconfirmed, "recovery_required"},
		{&ocifiles.RecoveryError{Backup: "private-fragment"}, "recovery_required"},
		{errors.Join(ocifiles.ErrCheckpoint, errors.New("private-fragment")), "checkpoint_failed"},
		{errors.New("private-fragment"), "write_failed"},
	} {
		s := failedWriter{&memFiles{map[string]string{"a": "old"}}, v.e}
		for _, name := range []string{"mac_write", "mac_edit"} {
			args := map[string]string{"path": "a", "sha256": sha("old"), "content": "private-fragment"}
			if name == "mac_edit" {
				args["old"] = "old"
			}
			raw, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
			r, e := callTool(raw, s, true)
			if e != nil || r["isError"] != true {
				t.Fatal(name, e)
			}
			msg := r["content"].([]map[string]string)[0]["text"]
			if !strings.HasPrefix(msg, v.code+":") || strings.Contains(msg, "private-fragment") {
				t.Fatal(name, msg)
			}
		}
	}
}
