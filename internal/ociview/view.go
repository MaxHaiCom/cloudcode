// Package ociview serves a short-lived, loopback-only noVNC viewer.
//
// The package deliberately owns the listener and the RFB connection for one
// browser session. It never opens a remote-debugging port and it does not
// expose a shell or browser profile. Callers provide the RFB transport and a
// launch function so platform-specific browser launching stays outside this
// package.
package ociview

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

const (
	pagePath      = "/vnc.html"
	websocketPath = "/ws"
	maxAssetBytes = 32 << 20
	tokenBytes    = 32
	launchTimeout = 15 * time.Second
)

var errSessionClosed = errors.New("viewer session closed")

// Show starts one loopback viewer and waits until its context or browser
// session ends. The supplied assets must contain vnc.html and its
// relative noVNC assets. launch is called once with a URL containing the
// one-time fragment token. It is responsible for opening the URL.
func Show(ctx context.Context, rfb io.ReadWriteCloser, assets fs.FS, launch func(string) error) error {
	return serveView(ctx, rfb, assets, launch, pagePath, proxy)
}

// ShowApplication reuses only the one-shot authenticated loopback listener.
// The application protocol carries WebP rectangles and bounded input messages.
func ShowApplication(ctx context.Context, stream io.ReadWriteCloser, assets fs.FS, launch func(string) error, test bool) error {
	return serveView(ctx, stream, assets, launch, "/app.html", func(ctx context.Context, ws *websocket.Conn, c io.ReadWriteCloser) error {
		return application(ctx, ws, c, test)
	})
}

func serveView(ctx context.Context, rfb io.ReadWriteCloser, assets fs.FS, launch func(string) error, pagePath string, forward func(context.Context, *websocket.Conn, io.ReadWriteCloser) error) error {
	if ctx == nil || rfb == nil || assets == nil || launch == nil {
		return errors.New("viewer: nil argument")
	}
	if _, err := fs.Stat(assets, strings.TrimPrefix(pagePath, "/")); err != nil {
		return fmt.Errorf("viewer: %w is required", err)
	}
	token, err := randomToken()
	if err != nil {
		return fmt.Errorf("viewer token: %w", err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("viewer listener: %w", err)
	}
	addr := ln.Addr().String()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("viewer address: %w", err)
	}
	origin := "http://" + addr
	var accepted atomic.Bool
	attached := make(chan struct{})
	connected := make(chan error, 1)
	var once sync.Once
	finish := func(e error) { once.Do(func() { connected <- e }) }

	wsHandler := websocket.Server{
		Config: websocket.Config{Version: websocket.ProtocolVersionHybi13},
		Handshake: func(config *websocket.Config, req *http.Request) error {
			if req.Method != http.MethodGet || req.Host != addr || req.URL.Path != websocketPath {
				return errors.New("viewer: invalid websocket request")
			}
			if req.Header.Get("Origin") != origin {
				return errors.New("viewer: invalid websocket origin")
			}
			q := req.URL.Query().Get("token")
			if len(q) != len(token) || subtle.ConstantTimeCompare([]byte(q), []byte(token)) != 1 {
				return errors.New("viewer: invalid websocket token")
			}
			if !accepted.CompareAndSwap(false, true) {
				return errors.New("viewer: session already connected")
			}
			config.Origin, _ = url.Parse(origin)
			return nil
		},
		Handler: func(ws *websocket.Conn) {
			close(attached)
			ws.MaxPayloadBytes = maxAssetBytes
			ws.PayloadType = websocket.BinaryFrame
			finish(forward(ctx, ws, rfb))
		},
	}

	mux := http.NewServeMux()
	mux.Handle(websocketPath, wsHandler)
	mux.HandleFunc("/", assetHandler(assets, pagePath))
	server := &http.Server{Handler: hostOnly(addr, securityHeaders(mux)), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(ln) }()

	// The token lives in the URL fragment. noVNC's path parameter is decoded
	// by its URL parser and becomes the query used by the websocket endpoint.
	viewerURL := origin + pagePath + "#autoconnect=1&resize=scale&encrypt=0&reconnect=0&host=" + url.QueryEscape(host) + "&port=" + url.QueryEscape(port(addr)) + "&path=" + url.QueryEscape("ws?token="+token)
	if pagePath == "/app.html" {
		viewerURL = origin + pagePath + "#" + token
	}
	launchDone := make(chan error, 1)
	go func() { launchDone <- launch(viewerURL) }()
	select {
	case err := <-launchDone:
		if err != nil {
			_ = server.Close()
			_ = rfb.Close()
			return fmt.Errorf("viewer launch: %w", err)
		}
	case <-time.After(launchTimeout):
		_ = server.Close()
		_ = rfb.Close()
		return errors.New("viewer launch timed out")
	case <-ctx.Done():
		_ = server.Close()
		_ = rfb.Close()
		return ctx.Err()
	}

	select {
	case <-attached:
	case <-time.After(35 * time.Second):
		_ = server.Close()
		_ = rfb.Close()
		return errors.New("viewer connection timed out")
	case <-ctx.Done():
		_ = server.Close()
		_ = rfb.Close()
		return ctx.Err()
	}
	var result error
	select {
	case result = <-connected:
		if errors.Is(result, errSessionClosed) {
			result = nil
		}
	case <-ctx.Done():
		_ = rfb.Close()
		result = ctx.Err()
	case <-serveDone:
		result = errors.New("viewer server stopped")
	}
	_ = server.Close()
	_ = rfb.Close()
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
	}
	return result
}

func proxy(ctx context.Context, ws *websocket.Conn, rfb io.ReadWriteCloser) error {
	defer ws.Close()
	defer rfb.Close()
	closed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ws.Close()
			_ = rfb.Close()
		case <-closed:
		}
	}()
	result := make(chan error, 2)
	go func() { _, err := io.Copy(ws, rfb); result <- err }()
	go func() { _, err := io.Copy(rfb, ws); result <- err }()
	err := <-result
	close(closed)
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return errSessionClosed
	}
	return err
}

func assetHandler(assets fs.FS, page string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		for _, segment := range strings.Split(r.URL.Path, "/") {
			if segment == ".." {
				http.NotFound(w, r)
				return
			}
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" || name == "." {
			name = strings.TrimPrefix(page, "/")
		}
		if !fs.ValidPath(name) || strings.Contains(name, "..") {
			http.NotFound(w, r)
			return
		}
		f, err := assets.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() || info.Size() > maxAssetBytes {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType(name))
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.CopyN(w, f, info.Size())
	}
}

func hostOnly(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expected {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' ws://"+r.Host+"; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'sha256-/9PPJp0RDtPobChVxkPiMU+aOqJaic/KxxORSdYVFHE='; object-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func contentType(name string) string {
	if typ := mime.TypeByExtension(path.Ext(name)); typ != "" {
		return typ
	}
	return "application/octet-stream"
}

func randomToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func port(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return p
}
