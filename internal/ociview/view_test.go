package ociview

import (
	"context"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/net/websocket"
)

type closePipe struct{ net.Conn }

func TestShowProxiesBinaryRFBAndCleansUp(t *testing.T) {
	assets := fstestMap()
	rfbServer, rfbClient := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	launchURL := make(chan string, 1)
	result := make(chan error, 1)
	go func() {
		result <- Show(ctx, rfbServer, assets, func(s string) error { launchURL <- s; return nil })
	}()
	pageURL := mustReadURL(t, launchURL)
	frag, err := url.ParseQuery(pageURL.Fragment)
	if err != nil {
		t.Fatal(err)
	}
	wsURL := "ws://" + pageURL.Host + "/" + frag.Get("path")
	ws, err := websocket.Dial(wsURL, "", "http://"+pageURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	if err := websocket.Message.Send(ws, []byte("client-to-rfb")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("client-to-rfb"))
	if _, err := rfbClient.Read(buf); err != nil || string(buf) != "client-to-rfb" {
		t.Fatalf("RFB receive = %q, %v", buf, err)
	}
	go func() { _, _ = rfbClient.Write([]byte("rfb-to-client")) }()
	var got []byte
	if err := websocket.Message.Receive(ws, &got); err != nil || string(got) != "rfb-to-client" {
		t.Fatalf("websocket receive = %q, %v", got, err)
	}
	_ = ws.Close()
	_ = rfbClient.Close()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Show: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Show did not cleanly stop")
	}
}

func TestShowRejectsBadOriginAndStaticTraversal(t *testing.T) {
	assets := fstestMap()
	rfbServer, rfbClient := net.Pipe()
	defer rfbClient.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	launchURL := make(chan string, 1)
	result := make(chan error, 1)
	go func() { result <- Show(ctx, rfbServer, assets, func(s string) error { launchURL <- s; return nil }) }()
	pageURL := mustReadURL(t, launchURL)
	frag, _ := url.ParseQuery(pageURL.Fragment)
	wsURL := "ws://" + pageURL.Host + "/" + frag.Get("path")
	if _, err := websocket.Dial(wsURL, "", "http://evil.example"); err == nil {
		t.Fatal("bad origin unexpectedly connected")
	}
	resp, err := http.Get("http://" + pageURL.Host + "/../secret")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("traversal status %d", resp.StatusCode)
	}
	cancel()
	select {
	case <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("Show did not stop after context cancellation")
	}
}

func mustReadURL(t *testing.T, ch <-chan string) *url.URL {
	t.Helper()
	select {
	case raw := <-ch:
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Path != pagePath || !strings.Contains(u.Fragment, "path=") {
			t.Fatalf("unexpected launch URL %q", raw)
		}
		return u
	case <-time.After(2 * time.Second):
		t.Fatal("viewer was not launched")
		return nil
	}
}

func fstestMap() fs.FS {
	return fstest.MapFS{
		"vnc.html": &fstest.MapFile{Data: []byte("<!doctype html><script src='app.js'></script>")},
		"app.js":   &fstest.MapFile{Data: []byte("console.log('local')")},
	}
}
