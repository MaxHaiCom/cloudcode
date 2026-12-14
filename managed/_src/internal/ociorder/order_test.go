package ociorder

import (
	"bytes"
	"strings"
	"testing"
)

func TestExactOrderOnly(t *testing.T) {
	good := `{"type":"socks","server":"198.51.100.20","server_port":1080,"username":"example","password":"sample","detour":"do-not-export"}`
	frame := func(row string) []byte { return []byte(`{"outbounds":[` + row + `]}`) }
	for _, s := range []string{good, good + "," + good} {
		b, e := encode(frame(s))
		if e != nil || bytes.Contains(b, []byte("detour")) || !bytes.Contains(b, []byte(Address)) {
			t.Fatal("envelope")
		}
	}
	for _, s := range []string{"", strings.Replace(good, "1080", "36972", 1), good + "," + strings.Replace(good, "sample", "other", 1), strings.Replace(good, "sample", "", 1), strings.Replace(good, IP, "127.0.0.1", 1), strings.Replace(good, "socks", "http", 1)} {
		if b, e := encode(frame(s)); e == nil || b != nil {
			t.Fatal("wrong order accepted")
		}
	}
}
