package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const fixture = "演示.txt"
const fixtureID = "12345678-1234-4123-8123-123456789abc"
const firstText = "旧内容\n"
const finalText = "Mac 本地写入成功\n"
const logData = "{\"type\":\"test\",\"source\":\"cloudcode-offline-fixture\"}\n"

// No real home, project, credentials, CLI or model is used by demo.
func demo(launch func(string, int) error) error {
	root, e := os.MkdirTemp("", "cloudcode-example-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(root)
	wd := filepath.Join(root, "project")
	if os.Mkdir(wd, 0700) != nil || os.WriteFile(filepath.Join(wd, fixture), []byte(firstText), 0600) != nil {
		return invalid
	}
	// Synthetic local-only marker. The peer never needs the fixture value.
	if os.WriteFile(filepath.Join(wd, "private.txt"), []byte("const api_key = \"not-a-real-credential\""), 0600) != nil {
		return invalid
	}
	rounds := []int{1, 3, 2}
	for _, i := range rounds {
		o := options{files: []string{fixture, "private.txt"}, write: i == 1, cont: i != 1}
		h, e := newHost(wd, filepath.Join(root, "storage"), o)
		if e != nil {
			return e
		}
		e = h.hostSession(context.Background(), func(s string) error {
			if launch != nil {
				return launch(s, i)
			}
			return demoPeer(s, i)
		})
		h.close()
		if i == 3 {
			if !errors.Is(e, errUnconfirmed) {
				return fmt.Errorf("expected unconfirmed drop, got %v", e)
			}
			continue
		}
		if e != nil {
			return e
		}
	}
	b, e := os.ReadFile(filepath.Join(wd, fixture))
	if e != nil || string(b) != finalText {
		return invalid
	}
	fmt.Println("临时样例通过 · 敏感正文拦截、MCP 读写、拒绝越界和冲突、加密历史重开、第二次只读。未调用模型。")
	return nil
}

func demoPeer(sock string, round int) error {
	d, e := os.MkdirTemp("", "cloudcode-guest-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(d)
	ch, e := begin(sock, d)
	if e != nil {
		return e
	}
	defer ch.Close()
	if ch.Continue != (round != 1) || ch.sessionInfo.Write != (round == 1) {
		return invalid
	}
	c, e := dialRole(sock, "mac")
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	rx, tx := json.NewDecoder(c), json.NewEncoder(c)
	type object = map[string]any
	id := 0
	request := func(method string, params object) (json.RawMessage, error) {
		id++
		if tx.Encode(object{"id": id, "method": method, "jsonrpc": "2.0", "params": params}) != nil {
			return nil, invalid
		}
		var resp struct {
			ID     int
			Result json.RawMessage
		}
		if rx.Decode(&resp) != nil || resp.ID != id || resp.Result == nil {
			return nil, errors.New("MCP 请求或响应异常")
		}
		return resp.Result, nil
	}
	if _, e = request("initialize", object{"protocolVersion": "2025-11-25", "clientInfo": object{"name": "cloudcode-demo", "version": "1"}, "capabilities": object{}}); e != nil {
		return e
	}
	if tx.Encode(object{"jsonrpc": "2.0", "method": "notifications/initialized"}) != nil {
		return invalid
	}
	list, e := request("tools/list", object{})
	if e != nil {
		return e
	}
	var catalog struct{ Tools []struct{ Name string } }
	want := map[string]bool{"mac_list": true, "mac_search": true, "mac_read": true, "mac_check": true}
	if round == 1 {
		want["mac_write"] = true
		want["mac_edit"] = true
	}
	if json.Unmarshal(list, &catalog) != nil || len(catalog.Tools) != len(want) {
		return invalid
	}
	for _, tool := range catalog.Tools {
		if !want[tool.Name] {
			return invalid
		}
		delete(want, tool.Name)
	}
	call := func(name string, args object, wantErr bool) (object, error) {
		b, e := request("tools/call", object{"name": name, "arguments": args, "_meta": object{"progressToken": 42}})
		if e != nil {
			return nil, e
		}
		var a struct {
			Content []struct{ Text string }
			IsError bool
		}
		if json.Unmarshal(b, &a) != nil || len(a.Content) != 1 || a.IsError != wantErr {
			return nil, errors.New("MCP 授权与预期不符")
		}
		if wantErr {
			return nil, nil
		}
		var out object
		e = json.Unmarshal([]byte(a.Content[0].Text), &out)
		return out, e
	}
	blocked, e := request("tools/call", object{"name": "mac_read", "arguments": object{"path": "private.txt"}})
	if e != nil || !bytes.Contains(blocked, []byte("privacy_block")) || bytes.Contains(blocked, []byte("not-a-real")) {
		return errors.New("隐私样例未被阻止")
	}
	if _, e = call("mac_read", object{"path": "../other.txt"}, true); e != nil {
		return e
	}
	out, e := call("mac_read", object{"path": fixture}, false)
	if e != nil {
		return e
	}
	p := filepath.Join(d, "projects", ch.Project, fixtureID+".jsonl")
	if round == 1 {
		if out["content"] != firstText || out["sha256"] != digest([]byte(firstText)) {
			return invalid
		}
		write := object{"path": fixture, "sha256": out["sha256"], "content": finalText}
		if _, e = call("mac_write", write, false); e != nil {
			return e
		}
		if _, e = call("mac_write", write, true); e != nil {
			return e
		}
		if os.WriteFile(p, []byte(logData), 0600) != nil {
			return invalid
		}
		if e = ch.update(d, false); e != nil {
			return e
		}
	} else {
		if out["content"] != finalText {
			return invalid
		}
		if _, e = call("mac_write", object{"path": fixture, "sha256": out["sha256"], "content": "denied"}, true); e != nil {
			return e
		}
		b, e := os.ReadFile(p)
		if e != nil || string(b) != logData {
			return invalid
		}
	}
	// Intentionally close only after the read-only session proved it could
	// restore the last confirmed bytes. No final acknowledgement on this round.
	if round == 3 {
		return nil
	}
	return ch.update(d, true)
}
