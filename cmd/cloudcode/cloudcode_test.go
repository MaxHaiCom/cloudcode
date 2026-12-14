package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDemo(t *testing.T) {
	if e := demo(nil); e != nil {
		t.Fatal(e)
	}
}
func TestCLIAndIsolation(t *testing.T) {
	for _, argv := range [][]string{{"--write"}, {"--resume=../other"}, {"--resume", "--continue"}, {"--mcp", "state=/bin/sh"}, {"--mcp", "mac=/bin/sh"}, {"--dangerously-skip-permissions"}, {"--file", "main.go", "--model", "x"}} {
		if _, e := parse(argv); e == nil {
			t.Fatal(argv)
		}
	}
	for _, v := range []string{"picker", fixtureID} {
		a := []string{"--file", "main.go", "--write", "--resume"}
		if v != "picker" {
			a = append(a, v)
		}
		o, e := parse(a)
		if e != nil || o.resume != v || !o.write {
			t.Fatal(e)
		}
		ch := &channel{sessionInfo: sessionInfo{Resume: o.resume}}
		args, e := ch.args(guestPath, "/tmp/socket")
		if e != nil || !slices.Contains(args, "--restricted") || !slices.Contains(args, "--strict-mcp-config") || !slices.Contains(args, "--resume") {
			t.Fatal("unsafe options")
		}
	}
	if e := guest("/tmp/fake", false); !errors.Is(e, unsafeGuest) {
		t.Fatal("ordinary shell accepted")
	}
	for _, v := range guestEnv("/tmp/test", "/tmp/config", "p") {
		if strings.Contains(v, "API_KEY") || strings.Contains(v, "AUTH_TOKEN") || strings.Contains(v, "BASE_URL") || strings.Contains(v, "NO_PROXY") {
			t.Fatal("credential injection")
		}
	}
	if _, e := preflight(t.TempDir()); e == nil {
		t.Fatal("missing dedicated credentials accepted")
	}
	a := sshArgs("example.invalid", "/dev/null", runDir+"/test.sock", "/tmp/s")
	for _, v := range []string{"cloudcode", "/dev/null", "IdentityAgent=none", "StrictHostKeyChecking=yes", "ControlPath=none", "ExitOnForwardFailure=yes", "ForwardAgent=no"} {
		if !slices.Contains(a, v) {
			t.Fatal("missing", v)
		}
	}
	if slices.Contains(a, "ubuntu") {
		t.Fatal("administrative identity selected")
	}
	// Only evaluate the local OpenSSH client flags. No connection.
	if e := exec.Command("/usr/bin/ssh", append([]string{"-G"}, a...)...).Run(); e != nil {
		t.Fatal(e)
	}
}
func TestArchive(t *testing.T) {
	d := t.TempDir()
	s := snapshot{{fixtureID + ".jsonl", []byte(logData), time.Now().Truncate(time.Second).UnixNano()}}
	b, e := encode(s)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(d, "out")
	if restore(dir, b) != nil {
		t.Fatal("restore")
	}
	if os.WriteFile(filepath.Join(dir, "settings.json"), []byte("ignored"), 0600) != nil {
		t.Fatal("fixture")
	}
	again, e := capture(dir)
	if e != nil || !bytes.Equal(b, again) {
		t.Fatal("round trip or modification time changed", e)
	}
	for _, bad := range []string{"../" + fixtureID + ".jsonl", "settings.json", ".credentials.json", "a.jsonl", fixtureID + "/subagents/../other.jsonl"} {
		if logName(bad) {
			t.Fatal("bad path allowed")
		}
	}
	if !logName(fixtureID + "/subagents/agent-999abc.jsonl") {
		t.Fatal("valid agent log rejected")
	}
	if retains(s, nil) || retains(s, snapshot{{s[0].Name, []byte("{}\n"), s[0].Modified}}) {
		t.Fatal("lost history")
	}
	link := filepath.Join(dir, "11111111-1111-1111-1111-111111111111.jsonl")
	if os.Symlink(s[0].Name, link) != nil {
		t.Fatal("symlink")
	}
	if _, e := capture(dir); e == nil {
		t.Fatal("linked transcript")
	}
}
func withHost(t *testing.T, o options, fn func(*host, string, string) error) error {
	t.Helper()
	root := t.TempDir()
	h, e := newHost(root, filepath.Join(root, "store"), o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	return h.hostSession(context.Background(), func(sock string) error { return fn(h, sock, filepath.Join(root, "config")) })
}
func TestPartialAppend(t *testing.T) {
	e := withHost(t, options{}, func(h *host, s, d string) error {
		ch, e := begin(s, d)
		if e != nil {
			return e
		}
		defer ch.Close()
		name := filepath.Join(d, "projects", ch.Project, fixtureID+".jsonl")
		if os.WriteFile(name, []byte(logData), 0600) != nil || ch.update(d, false) != nil {
			return invalid
		}
		old := ch.previous
		if os.WriteFile(name, []byte(logData+"{"), 0600) != nil || ch.update(d, false) != nil || old != ch.previous {
			return invalid
		}
		if os.WriteFile(name, []byte(logData+"{}\n"), 0600) != nil || ch.update(d, false) != nil || old == ch.previous {
			return invalid
		}
		if os.WriteFile(name, []byte(logData+"{}\n{"), 0600) != nil || !errors.Is(ch.update(d, true), errChanging) {
			return invalid
		}
		if os.WriteFile(name, []byte(logData+"{}\n{}\n"), 0600) != nil {
			return invalid
		}
		return ch.update(d, true)
	})
	if e != nil {
		t.Fatal(e)
	}
}
func TestControlDropRevokesLiveFiles(t *testing.T) {
	checked := false
	e := withHost(t, options{}, func(h *host, s, d string) error {
		ch, e := begin(s, d)
		if e != nil {
			return e
		}
		c, e := dialRole(s, "mac")
		if e != nil {
			return e
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e = c.Write([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n")); e != nil {
			return e
		}
		var msg struct{ ID int }
		if json.NewDecoder(c).Decode(&msg) != nil || msg.ID != 1 {
			return invalid
		}
		ch.Close()
		line := make([]byte, 4)
		if _, e = c.Read(line); e == nil {
			return invalid
		} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
			return invalid
		}
		retry, e := dialRole(s, "mac")
		if e == nil {
			defer retry.Close()
			retry.SetDeadline(time.Now().Add(time.Second))
			if _, e := retry.Read(line); e == nil {
				return invalid
			} else if ne, ok := e.(net.Error); ok && ne.Timeout() {
				return invalid
			}
		}
		checked = true
		return nil
	})
	if !checked || e == nil {
		t.Fatal("missing control ACK did not close tools or failed to reject success", e)
	}
}
func TestMonitorStopsOnDisconnect(t *testing.T) {
	d := t.TempDir()
	id := digest([]byte("project"))
	if os.MkdirAll(filepath.Join(d, "projects", id), 0700) != nil {
		t.Fatal("fixture")
	}
	a, b := net.Pipe()
	defer a.Close()
	b.Close()
	ch := &channel{Conn: a, sessionInfo: sessionInfo{Project: id}, previous: digest(nil)}
	start := time.Now()
	cmd := exec.Command("/bin/sleep", "12")
	if monitor(ch, d, cmd, 15*time.Millisecond) == nil || cmd.ProcessState == nil || cmd.ProcessState.Success() || time.Since(start) > 2*time.Second {
		t.Fatal("guest remained running after control failure")
	}
}
func TestLoginState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "profile")
	p, e := openProfile(dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openProfile(dir); e == nil {
		t.Fatal("concurrent profile")
	}
	for _, name := range []string{".credentials.json", ".claude.json", "history.jsonl"} {
		if os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	if e = p.close(); e != nil {
		t.Fatal(e)
	}
	list, e := os.ReadDir(dir)
	if e != nil || len(list) != 2 {
		t.Fatal("unexpected files")
	}
	p, e = openProfile(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.close(); e != nil {
		t.Fatal(e)
	}
	if os.WriteFile(filepath.Join(dir, "stale.json"), []byte("x"), 0600) != nil {
		t.Fatal("fixture")
	}
	if _, e = openProfile(dir); e == nil {
		t.Fatal("unclean profile allowed")
	}
	status := `{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty","subscriptionType":"max"}`
	if !subscription([]byte(status)) {
		t.Fatal("subscription rejected")
	}
	for _, v := range []string{"{}", strings.Replace(status, "max", "free", 1), strings.Replace(status, "true", "false", 1), strings.Replace(status, "claude.ai", "api_key", 1), strings.Replace(status, "firstParty", "thirdParty", 1), strings.Replace(status, "}", `,"apiKeySource":"env"}`, 1)} {
		if subscription([]byte(v)) {
			t.Fatal("invalid auth accepted")
		}
	}
}
func TestAdapterGroup(t *testing.T) {
	for _, parentExits := range []bool{false, true} {
		d := t.TempDir()

		real, err := filepath.EvalSymlinks(d)
		if err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(real, "adapter")
		script := "#!/bin/sh\n/bin/sleep 30 &\necho $!\n"
		if !parentExits {
			script += "wait\n"
		}
		if e := os.WriteFile(exe, []byte(script), 0700); e != nil {
			t.Fatal(e)
		}
		checked := false
		e := withHost(t, options{adapters: map[string]string{"probe": exe}}, func(h *host, s, cfg string) error {
			ch, e := begin(s, cfg)
			if e != nil {
				return e
			}
			defer ch.Close()
			c, e := dialRole(s, "probe")
			if e != nil {
				return e
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(8 * time.Second))
			line, err := bufio.NewReader(c).ReadString(10)
			if err != nil {
				return errors.New("adapter did not signal readiness: " + err.Error())
			}
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || pid <= 1 {
				return errors.New("adapter readiness contained no PID")
			}
			defer func() {
				if !checked {
					syscall.Kill(pid, syscall.SIGKILL)
				}
			}()
			if !parentExits {
				ch.Close()
			}
			for i := 0; i < 250; i++ {
				if syscall.Kill(pid, 0) == syscall.ESRCH {
					checked = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !checked {
				return invalid
			}
			if parentExits {
				return ch.update(cfg, true)
			}
			return nil
		})
		if !checked || (parentExits && e != nil) || (!parentExits && e == nil) {
			t.Fatal("adapter lifecycle", parentExits, "exit verified", checked, e)
		}
	}
}
