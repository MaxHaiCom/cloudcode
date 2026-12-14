// Package ociorder imports just one explicitly approved residential order.
// No CLI flag, project file or remote input can choose the credential source,
// account, protocol, address or port. No file is written on either side.
package ociorder

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"syscall"
)

const IP = "198.51.100.20"
const Port = 1080
const Address = IP + ":1080"
const Protocol = "fixed-socks5"

var closed = errors.New("固定订单不存在、不一致或不安全，未发送凭据")

type order struct{ Address, TLSName, Username, Password string }

func (order) String() string   { return "[private]" }
func (order) GoString() string { return "[private]" }
func Valid(s string) bool {
	if len(s) < 1 || len(s) > 255 {
		return false
	}
	for _, r := range s {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}
func encode(raw []byte) ([]byte, error) {
	var cfg struct {
		Outbounds []struct {
			Type, Server, Username, Password string
			Port                             int `json:"server_port"`
		}
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil, closed
	}
	var selected order
	for _, o := range cfg.Outbounds {
		if o.Type != "socks" || o.Server != IP {
			continue
		}
		next := order{Address, "", o.Username, o.Password}
		if o.Port != Port || !Valid(next.Username) || !Valid(next.Password) || selected.Address != "" && selected != next {
			return nil, closed
		}
		selected = next
	}
	if selected.Address == "" {
		return nil, closed
	}
	b, e := json.Marshal(selected)
	if e != nil {
		return nil, closed
	}
	return append(b, '\n'), nil
}

// Deliver sends only the canonical envelope to the caller's pinned SSH pipe.
// Deliberately no API returning the credentials to another component.
func Deliver(dst io.Writer) error {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return closed
	}
	f, e := os.OpenFile("/etc/cloudcode/proxy.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return closed
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || int(s.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || s.Sys().(*syscall.Stat_t).Nlink != 1 || s.Size() > 4<<20 {
		return closed
	}
	b, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	defer clear(b)
	if e != nil || int64(len(b)) != s.Size() {
		return closed
	}
	payload, e := encode(b)
	if e != nil {
		return closed
	}
	defer clear(payload)
	if n, e := dst.Write(payload); e != nil || n != len(payload) {
		return closed
	}
	return nil
}
