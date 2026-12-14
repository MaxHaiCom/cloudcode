package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
)

func TestPrivacyAndGrants(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	p := "private-fixture.go"
	source := filepath.Join(root, p)
	safe := "package main\n"
	if os.WriteFile(source, []byte(safe), 0600) != nil {
		t.Fatal("fixture")
	}
	o := options{files: []string{p}, edit: []string{p}}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	s := liveStore{context.Background(), h.files, h.writable}
	if b, _, e := s.Read(p); b != safe || e != nil {
		t.Fatal(e)
	}
	bad := "password = \"local-fixture-marker\""
	if _, e := s.Write(p, digest([]byte(safe)), bad); !errors.Is(e, ocifiles.ErrSensitive) {
		t.Fatal("bad write", e)
	}
	if os.WriteFile(source, []byte(bad), 0600) != nil {
		t.Fatal("fixture change")
	}
	if b, sum, e := s.Read(p); b != "" || sum != "" || !errors.Is(e, ocifiles.ErrSensitive) {
		t.Fatal("leaked changed file")
	}
	if _, e := s.Write(p, digest([]byte(bad)), safe); !errors.Is(e, ocifiles.ErrSensitive) {
		t.Fatal("overwrote protected content")
	}
	if h.edits.Load() != 0 {
		t.Fatal("unexpected checkpoint")
	}
	id := digest([]byte(root))
	var summary, details bytes.Buffer
	if showGrants(&summary, base, id, nil) != nil || showGrants(&details, base, id, []string{"--files"}) != nil || strings.Contains(summary.String(), p) || !strings.Contains(details.String(), p) || strings.Contains(details.String(), "local-fixture") {
		t.Fatal("grant output")
	}
	for _, path := range []string{".state"} {
		blob, e := os.ReadFile(filepath.Join(accessDir(base, id), path))
		if e != nil || bytes.Contains(blob, []byte(p)) {
			t.Fatal("plaintext audit")
		}
	}
	b, _ := json.Marshal(map[string]string{"text": bad})
	if safeHistory(snapshot{{Data: b}}) == nil || safeHistory(snapshot{{Data: []byte(`{"text":"basic authentication, token = process.env.API_KEY;"}`)}}) != nil {
		t.Fatal("history protection")
	}
	if _, e := newHost(root, t.TempDir(), options{rules: p}); !errors.Is(e, ocifiles.ErrSensitive) {
		t.Fatal("rules", e)
	}
}
func TestNormalHistoryAndGuestEnv(t *testing.T) {
	for _, s := range []string{`export API_KEY="$ANTHROPIC_API_KEY"`, `password: "${DB_PASSWORD}"`, `token = "${access_token}"`, "const token = generatedToken;", "password = input_value\n", "access_token = existing_token\n", "token := refreshToken", "basic authentication", "const token = process.env.ACCESS_TOKEN;", "password = config.password\n"} {
		raw, _ := json.Marshal(map[string]string{"type": "user", "content": s})
		if safeHistory(snapshot{{Data: raw}}) != nil {
			t.Fatal("blocked normal conversation")
		}
	}
	t.Setenv("ANTHROPIC_BASE_URL", "https://example.invalid")
	t.Setenv("NO_PROXY", "*")
	env := guestEnv("/tmp/fixture", "/tmp/config", "sample")
	want := []string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1", "HTTP_PROXY=http://127.0.0.1:18080", "HTTPS_PROXY=http://127.0.0.1:18080", "DISABLE_AUTOUPDATER=1"}
	seen := map[string]bool{}
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || seen[k] || k == "NO_PROXY" || strings.HasPrefix(k, "ANTHROPIC_") {
			t.Fatal("unsafe environment")
		}
		seen[k] = true
	}
	for _, kv := range want {
		if !strings.Contains("\n"+strings.Join(env, "\n")+"\n", "\n"+kv+"\n") {
			t.Fatal("missing privacy option")
		}
	}
}
func TestBoundedGrantAudit(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	h, e := newHost(root, base, options{})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	for range 23 {
		if e = h.recordGrant(base, options{}); e != nil {
			t.Fatal(e)
		}
	}
	var b bytes.Buffer
	id := digest([]byte(root))
	if e = showGrants(&b, base, id, nil); e != nil || strings.Count(b.String(), "只读") != 20 {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(accessDir(base, id), ".state"), []byte("damaged"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = h.recordGrant(base, options{}); !errors.Is(e, errGrants) {
		t.Fatal("ignored damage", e)
	}
}
func TestPauseAndStructuredErrors(t *testing.T) {
	home := t.TempDir()
	if pauseGate(home) != nil || pauseCommand(home, []string{"pause", "0"}) == nil || pauseCommand(home, []string{"pause", "1441"}) == nil {
		t.Fatal("invalid pause")
	}
	if pauseFor(home, "manual", 60) != nil || pauseFor(home, "auth", 1) != nil || pauseGate(home) == nil {
		t.Fatal("gate")
	}
	cur, e := pauseState(home, nil)
	if e != nil || cur.Kind != "manual" || cur.Until < time.Now().Add(58*time.Minute).Unix() {
		t.Fatal("shortened hold", e)
	}
	if pauseCommand(home, []string{"unpause"}) != nil || pauseGate(home) != nil {
		t.Fatal("resume gate")
	}
	old := []byte("{\"type\":\"system\",\"subtype\":\"api_error\",\"error\":{\"status\":429}}\n")
	good := []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"id\":\"m1\"}}\n")
	if accountSignal(nil, snapshot{{Name: "test", Data: append(old, good...)}}) != "" {
		t.Fatal("recovered event")
	}
	for raw, want := range map[string]string{
		`{"type":"system","subtype":"api_error","error":{"status":429}}`:                                        "limit",
		`{"type":"system","subtype":"api_error","error":{"status":403}}`:                                        "forbidden",
		`{"type":"system","subtype":"api_error","error":{"status":401}}`:                                        "auth",
		`{"type":"assistant","isApiErrorMessage":true,"error":"verification_required"}`:                         "forbidden",
		`{"type":"assistant","error":"rate_limit"}`:                                                             "",
		`{"type":"user","text":"429 API Error","isApiErrorMessage":true,"error":"rate_limit"}`:                  "",
		`{"type":"system","subtype":"api_error","error":{"status":503}}`:                                        "",
		`{"type":"user","text":"{\"type\":\"assistant\",\"isApiErrorMessage\":true,\"error\":\"rate_limit\"}"}`: "",
	} {
		next := snapshot{{Name: "test", Data: []byte(raw + "\n")}}
		if got := accountSignal(nil, next); got != want || accountSignal(next, next) != "" {
			t.Errorf("unexpected event %s %s", got, want)
		}
	}
}
func TestStopAfterVerifiedAccountDelta(t *testing.T) {
	root, base, home := t.TempDir(), t.TempDir(), t.TempDir()
	h, e := newHost(root, base, options{})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h.onAccountError = func(reason string) {
		if reason != "limit" || pauseFor(home, reason, 15) != nil {
			t.Error("unexpected reason")
		}
		cancel()
	}
	data := []byte("{\"type\":\"system\",\"subtype\":\"api_error\",\"error\":{\"status\":429}}\n")
	err := h.hostSession(ctx, func(sock string) error {
		d := t.TempDir()
		ch, e := begin(sock, d)
		if e != nil {
			return e
		}
		defer ch.Close()
		if e = os.WriteFile(filepath.Join(d, "projects", ch.Project, fixtureID+".jsonl"), data, 0600); e != nil {
			return e
		}
		return ch.update(d, true)
	})
	h.close()
	if err == nil || pauseGate(home) == nil {
		t.Fatal("missing brake")
	}
	h, e = newHost(root, base, options{cont: true})
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	b, _, e := h.history.Load()
	if e != nil {
		t.Fatal(e)
	}
	catalog, e := loadCatalog(b)
	if e != nil {
		t.Fatal(e)
	}
	v, e := catalog.selectView(h.history, h.info)
	if e != nil || len(v) != 1 || !bytes.Equal(v[0].Data, data) {
		t.Fatal("last record lost", e)
	}
}
