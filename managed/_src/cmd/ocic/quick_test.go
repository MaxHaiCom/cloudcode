//go:build quickcheck && darwin

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Only an explicit, opt-in synthetic integration job may use the local Quick route.
// Do not attach a real account profile, project, adapter, or existing conversation.
func TestQuickRoundTrip(t *testing.T) {
	if os.Getenv("OCIC_SYNTHETIC_QUICK") != "1" {
		t.Skip("explicit Quick opt-in required")
	}
	runner, bin := os.Getenv("OCIC_TEST_QUICK_RUNNER"), os.Getenv("OCIC_TEST_BIN")
	for _, path := range []string{runner, bin, os.Getenv("OCIC_TEST_CLAUDE"), os.Getenv("OCIC_QUICK_LIB")} {
		if !filepath.IsAbs(path) {
			t.Fatal("need absolute integration paths")
		}
	}
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	answer := "OCIC-" + hex.EncodeToString(raw)
	wd, state := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(wd, "input.txt"), []byte(answer), 0600); err != nil {
		t.Fatal(err)
	}
	var id string
	if os.WriteFile(filepath.Join(wd, "result.json"), []byte("{\"code\":\"FILL\"}\n"), 0600) != nil {
		t.Fatal("fixture")
	}
	var previous []byte
	for round := 1; round <= 3; round++ {
		o := options{files: []string{"input.txt", "result.json"}, edit: []string{"result.json"}}
		prompt := "Use mcp__mac__mac_search with query OCIC- to find the entire code in input.txt. Use mcp__mac__mac_read on result.json (line 1) to get its sha256. Use mcp__mac__mac_edit on result.json with that sha256, old FILL, and content equal to the full OCIC code. Finally call mcp__mac__mac_check on result.json and confirm valid is true. Reply with just the raw OCIC code, no quotes or formatting. Do not use other tools."
		if round >= 2 {
			o = options{resume: id}
			if round == 3 {
				o = options{cont: true}
			}
			prompt = "Without using tools, repeat exactly the OCIC code you read in the preceding turn. Return just the code."
		}
		h, e := newHost(wd, state, o)
		if e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 115*time.Second)
		e = h.hostSession(ctx, func(s string) error {
			home, e := os.MkdirTemp("", "ocic-quick-")
			if e != nil {
				return e
			}
			defer os.RemoveAll(home)
			work, cfg := filepath.Join(home, "work"), filepath.Join(home, "cfg")
			if os.Mkdir(work, 0700) != nil || os.WriteFile(filepath.Join(home, "temporary-fixture"), nil, 0600) != nil {
				return invalid
			}
			ch, e := begin(s, cfg)
			if e != nil {
				return e
			}
			defer ch.Close()
			if round >= 2 && (len(ch.logs) != 1 || !bytes.Equal(ch.logs[0].Data, previous)) {
				return fmt.Errorf("restored transcript mismatch")
			}
			args, e := ch.args(bin, s)
			if e != nil {
				return e
			}
			args = append(args, "--print", "--verbose", "--output-format", "stream-json", "--permission-mode", "dontAsk", "--max-turns", "6", "--disable-slash-commands", "--disallowedTools", "Agent,Skill")
			if round == 1 {
				args = append(args, "--allowedTools", "mcp__mac__mac_read,mcp__mac__mac_search,mcp__mac__mac_edit,mcp__mac__mac_check")
			}
			args = append(args, "--", prompt)
			p := exec.CommandContext(ctx, "/usr/bin/python3", append([]string{"-IBS", runner}, args...)...)
			p.Env = []string{"PATH=/usr/bin:/bin", "LANG=en_US.UTF-8", "HOME=" + home, "TMPDIR=" + home, "CLAUDE_CONFIG_DIR=" + cfg, "CLAUDE_CODE_PROJECT_DIR_NAME=" + ch.Project,
				"OCIC_TEST_CLAUDE=" + os.Getenv("OCIC_TEST_CLAUDE"), "OCIC_QUICK_LIB=" + os.Getenv("OCIC_QUICK_LIB"), "OCIC_SYNTHETIC_QUICK=1"}
			p.Dir = work
			p.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			p.Cancel = func() error { return syscall.Kill(-p.Process.Pid, syscall.SIGKILL) }
			p.WaitDelay = 2 * time.Second
			var out, stderr bytes.Buffer
			p.Stdout, p.Stderr = &out, &stderr
			runErr := monitor(ch, cfg, p, 4*time.Second)
			var ok, match, listed, wr, read, write, checked, searched bool
			var events, tools int
			var result string
			for _, line := range bytes.Split(out.Bytes(), []byte{'\n'}) {
				var row struct {
					Type, Result string
					Session      string `json:"session_id"`
					IsError      bool   `json:"is_error"`
					Tools        []string
					Message      struct{ Content []struct{ Type, Name string } }
				}
				if json.Unmarshal(line, &row) != nil {
					continue
				}
				events++
				for _, tool := range row.Tools {
					if tool == "mcp__mac__mac_read" {
						listed = true
					}
					if tool == "mcp__mac__mac_write" {
						wr = true
					}
					if tool == "Bash" || tool == "Read" || tool == "Write" || tool == "Edit" || tool == "Agent" {
						return fmt.Errorf("unexpected built-in capability")
					}
				}
				for _, block := range row.Message.Content {
					if block.Type == "tool_use" {
						tools++
						read = read || block.Name == "mcp__mac__mac_read"
						write = write || block.Name == "mcp__mac__mac_edit"
						searched = searched || block.Name == "mcp__mac__mac_search"
						checked = checked || block.Name == "mcp__mac__mac_check"
					}
				}
				if row.Type == "result" {
					result = row.Result
					if !uuid.MatchString(row.Session) || (id != "" && id != row.Session) {
						return fmt.Errorf("wrong session id")
					}
					id = row.Session
					ok = !row.IsError
					match = strings.TrimSpace(row.Result) == answer
				}
			}
			t.Logf("round=%d CLI=%v events=%d stderr_bytes=%d read_listed=%t write_listed=%t tool_calls=%d read=%t write=%t check=%t answer_match=%t logs=%d", round, runErr, events, stderr.Len(), listed, wr, tools, read, write, checked, match, len(ch.logs))
			t.Logf("search=%t edit=%t", searched, write)
			if runErr != nil || !ok || !match || !listed || wr != (round == 1) || (round == 1 && (!read || !write || !checked || !searched)) || (round >= 2 && tools > 0) {
				for _, needle := range []string{"Invalid API key", "API Error", "Connection error", "unknown option", "not found", "No conversation found", "unavailable", "Invalid model", "Request timed out", "Permission denied", "not allowed", "Failed to authenticate", "not supported", "Invalid argument", "maximum number of turns", "Bad Request", "Could not", "401", "403", "429", "503"} {
					if strings.Contains(result, needle) || bytes.Contains(stderr.Bytes(), []byte(needle)) {
						t.Log("error classifier", needle)
					}
				}
				return fmt.Errorf("Quick integration acceptance failed")
			}
			if round == 1 && len(ch.logs) == 1 && !bytes.Contains(ch.logs[0].Data, []byte(`\"valid\":true`)) {
				return fmt.Errorf("Mac check did not report success")
			}
			if len(ch.logs) != 1 || ch.logs[0].Name != id+".jsonl" || len(ch.logs[0].Data) <= len(previous) || !bytes.Contains(ch.logs[0].Data, []byte(answer)) {
				return fmt.Errorf("project transcript not persisted as expected")
			}
			previous = append([]byte(nil), ch.logs[0].Data...)
			return nil
		})
		cancel()
		h.close()
		if e != nil {
			t.Fatal(e)
		}
		b, e := os.ReadFile(filepath.Join(wd, "result.json"))
		var resultFile map[string]string
		if e != nil || json.Unmarshal(b, &resultFile) != nil || len(resultFile) != 1 || resultFile["code"] != answer {
			t.Fatal("local write did not match")
		}
	}
	t.Log("Quick restricted real search, read, local edit, check, encrypted re-open, native resume and continue verified")
}
