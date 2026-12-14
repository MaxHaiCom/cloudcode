//go:build integration && linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/MaxHaiCom/cloudcode/internal/egress"
	"github.com/MaxHaiCom/cloudcode/internal/engine"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsolatedSingBox(t *testing.T) {
	if os.Getpid() != 1 || os.Geteuid() == 0 || os.Getenv("OCIC_PRIVATE_NET") != "1" {
		t.Fatal("run via oci/test-engine.py")
	}
	if faces, e := net.Interfaces(); e != nil || len(faces) != 1 || faces[0].Name != "lo" {
		t.Fatal("net namespace")
	}
	path := os.Getenv("OCIC_TEST_SB")
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("root")
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal("key")
	}
	name := "provider.invalid"
	crt := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &crt, &crt, &key.PublicKey, key)
	if e != nil {
		t.Fatal("test certificate")
	}
	ca := filepath.Join(dir, "ca.pem")
	if os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600) != nil {
		t.Fatal("ca")
	}
	t.Setenv("SSL_CERT_FILE", ca)
	env := []string{"HOME=" + dir, "SSL_CERT_FILE=" + ca, "PATH=/usr/bin:/bin", "LANG=C"}
	ln, e := tls.Listen("tcp4", endpointIP+":18443", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal("listen")
	}
	defer ln.Close()
	canary, e := net.Listen("tcp4", "1.1.1.1:8443")
	if e != nil {
		t.Fatal("canary")
	}
	defer canary.Close()
	c, e := net.DialTimeout("tcp4", canary.Addr().String(), time.Second)
	if e != nil {
		t.Fatal("canary control")
	}
	c.Close()
	cc, e := canary.Accept()
	if e != nil {
		t.Fatal("canary accept")
	}
	cc.Close()
	var challenges, requests, accepted, bypass atomic.Int32
	go func() {
		for {
			c, e := canary.Accept()
			if e != nil {
				return
			}
			bypass.Add(1)
			c.Close()
		}
	}()
	random := make([]byte, 32)
	if _, e = rand.Read(random); e != nil {
		t.Fatal("random")
	}
	u := engine.Upstream{Address: ln.Addr().String(), TLSName: name, Username: "fixture", Password: base64.RawURLEncoding.EncodeToString(random)}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username+":"+u.Password))
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(16 * time.Second))
				r, e := http.ReadRequest(bufio.NewReader(c))
				if e != nil || r.Method != "CONNECT" {
					return
				}
				h := r.Header.Get("Proxy-Authorization")
				if h == "" {
					challenges.Add(1)
				} else {
					requests.Add(1)
				}
				if h != want {
					io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					return
				}
				if r.Host != canary.Addr().String() {
					return
				}
				accepted.Add(1)
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var p [4]byte
				if _, e := io.ReadFull(c, p[:]); e == nil && string(p[:]) == "ping" {
					io.WriteString(c, "pong")
					io.Copy(io.Discard, c)
				}
			}(c)
		}
	}()
	bad := u
	bad.TLSName = "wrong.invalid"
	if serve(context.Background(), dir, path, bad, env, func() error { t.Fatal("unverified provider"); return nil }) == nil || requests.Load() != 0 || challenges.Load() != 0 {
		t.Fatal("wrong identity received data")
	}
	t.Log("certificate rejected before authentication")
	file := filepath.Join(dir, "engine-client.json")
	var previous *egress.Proxy
	for _, mode := range []string{"bad-password", "good", "restart"} {
		test := u
		if mode == "bad-password" {
			test.Password = u.Password + "-wrong"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ready := make(chan struct{})
		end := make(chan error, 1)
		go func() { end <- serve(ctx, dir, path, test, env, func() error { close(ready); return nil }) }()
		select {
		case e := <-end:
			t.Fatalf("early stop %v %s challenges=%d", e, mode, challenges.Load())
		case <-ready:
		case <-ctx.Done():
			t.Fatal("not ready")
		}
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal("gate identity missing")
		}
		if bytes.Contains(b, []byte(test.Password)) || bytes.Contains(b, []byte(u.Password)) || bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Fatal("credential isolation")
		}
		var a struct{ ServerName, Certificate, Username, Password string }
		if json.Unmarshal(b, &a) != nil {
			t.Fatal("invalid identity")
		}
		p, e := egress.NewAuthenticatedProxy(frontend, a.ServerName, []byte(a.Certificate), a.Username, a.Password)
		if e != nil || p.VerifyPeer(ctx) != nil {
			t.Fatal("private listener")
		}
		if previous != nil && previous.VerifyPeer(ctx) == nil {
			t.Fatal("stale session")
		}
		previous = p
		stream, e := p.DialContext(ctx, canary.Addr().String())
		if e == nil {
			defer stream.Close()
			stream.SetDeadline(time.Now().Add(3 * time.Second))
			_, e = io.WriteString(stream, "ping")
			var b [4]byte
			if e == nil {
				_, e = io.ReadFull(stream, b[:])
			}
			if e == nil && string(b[:]) != "pong" {
				t.Fatal("wrong reply")
			}
		}
		if (e == nil) != (mode != "bad-password") {
			t.Fatalf("mode %s accepted=%d requests=%d", mode, accepted.Load(), requests.Load())
		}
		cancel()
		select {
		case <-end:
		case <-time.After(4 * time.Second):
			t.Fatal("orphan")
		}
		if stream != nil {
			stream.SetReadDeadline(time.Now().Add(time.Second))
			_, err := stream.Read(make([]byte, 1))
			if err == nil {
				t.Fatal("old stream still usable")
			}
			if x, ok := err.(net.Error); ok && x.Timeout() {
				t.Fatal("stream did not close")
			}
			stream.Close()
		}
		if _, e := os.Lstat(file); !os.IsNotExist(e) {
			t.Fatal("stale identity")
		}
		if _, e := net.DialTimeout("tcp4", frontend, 100*time.Millisecond); e == nil {
			t.Fatal("stale listener")
		}
		t.Logf("mode=%s cleaned=true", mode)
	}
	if accepted.Load() != 2 || requests.Load() < 3 || challenges.Load() != 3 || bypass.Load() != 0 {
		t.Fatalf("unexpected counts good=%d req=%d challenge=%d direct=%d", accepted.Load(), requests.Load(), challenges.Load(), bypass.Load())
	}
	t.Log("real sing-box ARM64 with local TLS fixture, no direct fallback")
}
