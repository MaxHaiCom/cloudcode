package ocirpc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOfflinePreview(t *testing.T) {
	var requests atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer sink.Close()
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", offlineProfile, "/usr/bin/python3", "-IBS", "-c", `import errno,socket,sys
from urllib.parse import urlparse
u=urlparse(sys.argv[1])
s=socket.socket()
s.settimeout(2)
sys.exit(0 if s.connect_ex((u.hostname,u.port)) in (errno.EPERM,errno.EACCES) else 1)`, sink.URL)
	if probe.Run() != nil {
		t.Fatal("renderer network policy was not enforced")
	}
	text := strings.ReplaceAll(`<title>Mac</title><link rel="preload" href="TARGET" as="image"><style>@import url("TARGET");body{background:url(TARGET)}h1{width:560px}</style><h1>Heading</h1><button onclick='alert(1)'>Run</button><input value='HIDDEN'><img src=TARGET><iframe src=TARGET></iframe><meta http-equiv=refresh content="0;url=TARGET"><script>document.body.innerHTML='CHANGED';fetch("TARGET")</script>`, "TARGET", sink.URL)
	s := &memFiles{map[string]string{"sample.html": text, "sample.go": text}}
	raw := json.RawMessage(`{"name":"mac_preview","arguments":{"path":"sample.html"}}`)
	if _, e := sessionCall(raw, s, true, false); e == nil {
		t.Fatal("implicit browser")
	}
	if _, e := Preview(context.Background(), s, "sample.go"); e == nil {
		t.Fatal("not html")
	}
	if _, e := Preview(context.Background(), s, "unknown.html"); e == nil {
		t.Fatal("unknown")
	}
	r, e := sessionCall(raw, s, false, true)
	if e != nil {
		t.Fatal(e)
	}
	out := r["content"].([]map[string]string)[0]["text"]
	for _, v := range []string{`"overflow":true`, `"overflow":false`, `"viewport":390`, `"viewport":1280`, "Heading", "Run", sha(text)} {
		if !strings.Contains(out, v) {
			t.Fatal("missing", v, out)
		}
	}
	if requests.Load() != 0 || strings.Contains(out, "CHANGED") || strings.Contains(out, "HIDDEN") || strings.Contains(out, sink.URL) {
		t.Fatal("untrusted behavior")
	}
}
