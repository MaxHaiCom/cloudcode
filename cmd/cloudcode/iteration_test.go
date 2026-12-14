package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
)

func TestSavedPlanEnforcesIndividualWrites(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(t.TempDir(), "presets")
	for _, file := range []string{"read.md", "edit.md"} {
		if os.WriteFile(filepath.Join(root, file), []byte("original"), 0600) != nil {
			t.Fatal("fixture")
		}
	}
	cmd := []string{"save", "daily", "--file", "read.md", "--edit", "edit.md", "--edit", "new.md"}
	if e := projectCommand(cmd, root, base); e != nil {
		t.Fatal(e)
	}
	if projectCommand(cmd, root, base) == nil {
		t.Fatal("overwrote immutable preset")
	}
	for _, v := range [][]string{{"plan", "--preset", "daily", "--write"}, {"plan", "--preset", "daily", "--edit", "other"}, {"save", "login", "--file", ".env"}, {"save", "bad", "--file", "f", "--mcp", "evil=/bin/sh"}} {
		if projectCommand(v, root, base) == nil {
			t.Fatal("unexpected escalation", v)
		}
	}
	o, e := parse([]string{"--preset", "daily"})
	if e != nil {
		t.Fatal(e)
	}
	if e = o.resolve(root, base); e != nil {
		t.Fatal(e)
	}
	h, e := newHost(root, base, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.close()
	store := liveStore{context.Background(), h.files, h.writable}
	if len(store.Writable()) != 2 {
		t.Fatal("wrong grant")
	}
	_, hash, e := store.Read("read.md")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Write("read.md", hash, "bad"); !errors.Is(e, ocifiles.ErrUnauthorized) {
		t.Fatal("read-only write accepted")
	}
	if _, e = store.Write("edit.md", hash, "changed"); e != nil {
		t.Fatal(e)
	}
	if _, e = store.Write("new.md", "new", "new"); e != nil {
		t.Fatal(e)
	}
	if _, _, e = store.Read("other.md"); e == nil {
		t.Fatal("unlisted read accepted")
	}
	other := t.TempDir()
	if projectCommand([]string{"plan", "--preset", "daily"}, other, base) == nil {
		t.Fatal("preset escaped project")
	}
	if _, e = os.Stat(filepath.Join(base, h.info.Project, ".state")); !os.IsNotExist(e) {
		t.Fatal("project command wrote transcript")
	}
}

func TestScopedHistoryAndIncrementalWire(t *testing.T) {
	id2 := "11111111-1111-1111-1111-111111111111"
	data := []byte("{\"test\":\"" + strings.Repeat("x", 1<<20) + "\"}\n")
	all := snapshot{{id2 + ".jsonl", []byte(logData), 10}, {fixtureID + ".jsonl", data, 20}, {fixtureID + "/subagents/agent-a.jsonl", []byte(logData), 21}}
	if s, e := selectLogs(all, sessionInfo{}); e != nil || len(s) != 0 {
		t.Fatal("fresh history disclosure")
	}
	if s, e := selectLogs(all, sessionInfo{Resume: id2}); e != nil || len(s) != 1 || s[0].Name != all[0].Name {
		t.Fatal("UUID selection")
	}
	if s, e := selectLogs(all, sessionInfo{Resume: "picker"}); e != nil || len(s) != 3 {
		t.Fatal("picker")
	}
	if _, e := selectLogs(all, sessionInfo{Resume: "22222222-2222-2222-2222-222222222222"}); e == nil {
		t.Fatal("unknown session")
	}
	prev, e := selectLogs(all, sessionInfo{Continue: true})
	if e != nil || len(prev) != 2 {
		t.Fatal("recent family")
	}
	next := append(snapshot(nil), prev...)
	next[0].Data = append(bytes.Clone(prev[0].Data), []byte("{}\n")...)
	next[0].Modified++
	b, e := changes(prev, next)
	if e != nil || len(b) > 256 {
		t.Fatal("large retransmit", len(b), e)
	}
	result, e := applyChanges(prev, b)
	if e != nil || !bytes.Equal(result[0].Data, next[0].Data) {
		t.Fatal("delta")
	}
	merged, e := mergeLogs(all, prev, result)
	if e != nil || len(merged) != 3 || !bytes.Equal(merged[0].Data, all[0].Data) {
		t.Fatal("unselected transcript lost")
	}
	if _, e = mergeLogs(all, nil, snapshot{all[0]}); e == nil {
		t.Fatal("hidden session overwritten")
	}
	if _, e = changes(next, prev); e == nil {
		t.Fatal("truncation accepted")
	}
	var edits []delta
	if e = json.Unmarshal(b, &edits); e != nil {
		t.Fatal(e)
	}
	edits[0].Offset--
	bad, _ := json.Marshal(edits)
	if _, e = applyChanges(prev, bad); e == nil {
		t.Fatal("misaligned append")
	}
	t.Logf("original bytes %d, incremental wire bytes %d", len(data), len(b))
}

func TestHistoryAcrossFreshSessions(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	ids := []string{fixtureID, "11111111-1111-1111-1111-111111111111"}
	for i := 0; i < 3; i++ {
		o := options{}
		if i == 2 {
			o.resume = ids[0]
		}
		h, e := newHost(root, base, o)
		if e != nil {
			t.Fatal(e)
		}
		d := t.TempDir()
		e = h.hostSession(context.Background(), func(sock string) error {
			ch, e := begin(sock, d)
			if e != nil {
				return e
			}
			defer ch.Close()
			if i == 2 {
				if len(ch.logs) != 1 || ch.logs[0].Name != ids[0]+".jsonl" {
					return invalid
				}
			} else {
				if len(ch.logs) != 0 {
					return errors.New("fresh session received unrelated history")
				}
				path := filepath.Join(d, "projects", ch.Project, ids[i]+".jsonl")
				if os.WriteFile(path, []byte(logData), 0600) != nil {
					return invalid
				}
			}
			return ch.update(d, true)
		})
		h.close()
		if e != nil {
			t.Fatal(e)
		}
	}
	if e := listSessions(base, digest([]byte(root))); e != nil {
		t.Fatal(e)
	}
}

func TestProfileRecovery(t *testing.T) {
	d := filepath.Join(t.TempDir(), "profile")
	p, e := openProfile(d)
	if e != nil {
		t.Fatal(e)
	}
	if os.WriteFile(filepath.Join(d, ".claude.json"), []byte("{}"), 0600) != nil || os.Mkdir(filepath.Join(d, "projects"), 0700) != nil {
		t.Fatal("fixture")
	}
	p.lock.Close() // simulate the kernel releasing flock without normal cleanup
	p, e = openProfile(d)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(d, "projects")); !os.IsNotExist(e) {
		t.Fatal("old content survived")
	}
	if _, e = os.Stat(filepath.Join(d, ".claude.json")); e != nil {
		t.Fatal("account state lost")
	}
	if e = p.close(); e != nil {
		t.Fatal(e)
	}
	if os.Symlink(".claude.json", filepath.Join(d, marker)) != nil {
		t.Fatal("fixture")
	}
	if _, e = openProfile(d); e == nil {
		t.Fatal("unsafe marker accepted")
	}
}

// Send an actual termination signal to the Mac host process, not to its SSH peer.
func TestHostSignal(t *testing.T) {
	if exe := os.Getenv("CLOUDCODE_SIGNAL_FIXTURE"); exe != "" {
		ctx, stop := macSignals()
		defer stop()
		root := t.TempDir()
		h, e := newHost(root, root, options{adapters: map[string]string{"probe": exe}})
		if e != nil {
			t.Fatal(e)
		}
		defer h.close()
		e = h.hostSession(ctx, func(sock string) error {
			ch, e := begin(sock, t.TempDir())
			if e != nil {
				return e
			}
			defer ch.Close()
			c, e := dialRole(sock, "probe")
			if e != nil {
				return e
			}
			defer c.Close()
			line, e := bufio.NewReader(c).ReadString('\n')
			if e != nil {
				return e
			}
			fmt.Print(line)
			<-ctx.Done()
			return ctx.Err()
		})
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
		return
	}
	d, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	exe := filepath.Join(d, "probe")
	if os.WriteFile(exe, []byte("#!/bin/sh\n/bin/sleep 20 &\necho $!\nwait\n"), 0700) != nil {
		t.Fatal("fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHostSignal$")
	p.Env = append(os.Environ(), "CLOUDCODE_SIGNAL_FIXTURE="+exe)
	stdout, e := p.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Start(); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(stdout).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	pid, e := strconv.Atoi(strings.TrimSpace(line))
	if e != nil || pid <= 1 {
		t.Fatal("no live child", e)
	}
	if syscall.Kill(pid, 0) != nil {
		t.Fatal("not running")
	}
	if e = p.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	if e = p.Wait(); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 200; i++ {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("descendant survived Mac host termination")
}
