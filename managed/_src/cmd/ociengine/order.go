package main

import (
	"context"
	"encoding/json"
	"github.com/MaxHaiCom/cloudcode/internal/engine"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
	"io"
	"net"
	"strconv"
	"time"
)

// One explicit user-authorized exception for RFC 1929 on this exact order.
// The ordinary authenticated HTTPS engine remains TLS-only; never retry it
// as SOCKS, even on certificate errors.
func orderOK(u engine.Upstream) bool {
	return u.Address == ociorder.Address && u.TLSName == "" && ociorder.Valid(u.Username) && ociorder.Valid(u.Password)
}
func method(ctx context.Context) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	s, e := d.DialContext(ctx, "tcp4", ociorder.Address)
	if e != nil {
		return closed
	}
	defer s.Close()
	if s.SetDeadline(time.Now().Add(4*time.Second)) != nil {
		return closed
	}
	if _, e = s.Write([]byte{5, 1, 2}); e != nil {
		return closed
	}
	var r [2]byte
	if _, e = io.ReadFull(s, r[:]); e != nil || r != [2]byte{5, 2} {
		return closed
	}
	return nil
}
func orderConfig(u engine.Upstream, id *engine.Identity) ([]byte, error) {
	if !orderOK(u) {
		return nil, closed
	}
	return renderOrder(u, id, ociorder.IP, ociorder.Port)
}
func renderOrder(u engine.Upstream, id *engine.Identity, ip string, port int) ([]byte, error) {
	if u.Address != net.JoinHostPort(ip, strconv.Itoa(port)) || u.TLSName != "" || !ociorder.Valid(u.Username) || !ociorder.Valid(u.Password) {
		return nil, closed
	}
	b, e := engine.Config(engine.SingBox, frontend, engine.Upstream{Address: u.Address}, id)
	if e != nil {
		return nil, closed
	}
	defer clear(b)
	var spec map[string]json.RawMessage
	if json.Unmarshal(b, &spec) != nil || spec["inbounds"] == nil || spec["route"] == nil {
		return nil, closed
	}
	out, e := json.Marshal([]map[string]any{{"type": "socks", "version": "5", "tag": "upstream", "server": ip, "server_port": port, "username": u.Username, "password": u.Password}})
	if e != nil {
		return nil, closed
	}
	defer clear(out)
	spec["outbounds"] = out
	return json.Marshal(spec)
}
