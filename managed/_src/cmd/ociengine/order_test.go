package main

import (
	"bytes"
	"encoding/json"
	"github.com/MaxHaiCom/cloudcode/internal/engine"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
	"testing"
)

func TestOrderCannotBecomeFallback(t *testing.T) {
	key := lease{ociorder.Address, "", "test-user", "test-only"}
	b, _ := json.Marshal(key)
	fixed := engine.Upstream{Address: ociorder.Address}
	if _, e := parse(bytes.NewReader(b), fixed); e == nil {
		t.Fatal("ordinary mode accepted plaintext")
	}
	u, e := parseMode(bytes.NewReader(b), fixed, true)
	if e != nil {
		t.Fatal("not accepted")
	}
	id, e := engine.NewIdentity()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := orderConfig(u, id); e == nil {
		t.Fatal("documentation endpoint must fail closed")
	}
	// Verify the successful config path without connecting to any host.
	u.Address = endpointIP + ":1080"
	cfg, e := renderOrder(u, id, endpointIP, 1080)
	if e != nil {
		t.Fatal(e)
	}
	var m struct {
		Outbounds []struct {
			Type, Server, Tag, Version string
			Port                       int `json:"server_port"`
		}
		Route struct{ Final string }
	}
	if json.Unmarshal(cfg, &m) != nil || len(m.Outbounds) != 1 || m.Route.Final != "upstream" {
		t.Fatal("unexpected alternative route")
	}
	o := m.Outbounds[0]
	if o.Type != "socks" || o.Version != "5" || o.Tag != "upstream" || o.Server != endpointIP || o.Port != 1080 {
		t.Fatal("wrong order")
	}
	for _, addr := range []string{"127.0.0.1:80", ociorder.IP + ":443", "1.1.1.1:1080"} {
		u.Address = addr
		if _, e := orderConfig(u, id); e == nil {
			t.Fatal("other address allowed")
		}
	}
}
