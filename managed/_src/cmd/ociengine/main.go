// ociengine owns one sing-box process, never the machine's route table.
// A missing protected credential or any lost dependency means no service.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/engine"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
)

const binarySHA = "REBUILD_PIN_010"
const frontend = "127.0.0.1:28443"

var closed = errors.New("private upstream unavailable")

type lease struct{ Address, TLSName, Username, Password string }

func (l lease) String() string   { return "[private]" }
func (l lease) GoString() string { return l.String() }
func parse(in io.Reader, allowed engine.Upstream) (engine.Upstream, error) {
	return parseMode(in, allowed, false)
}
func parseMode(in io.Reader, allowed engine.Upstream, plainOrder bool) (engine.Upstream, error) {
	var empty engine.Upstream
	b, e := io.ReadAll(io.LimitReader(in, 8193))
	defer clear(b)
	if e != nil || len(b) > 8192 {
		return empty, closed
	}
	var l lease
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&l) != nil || d.Decode(new(any)) != io.EOF {
		return empty, closed
	}
	// The sender produces a canonical envelope. Reject aliases, duplicate keys
	// and objects with ignored properties before handling credentials.
	canonical, e := json.Marshal(l)
	defer clear(canonical)
	if e != nil || !bytes.Equal(bytes.TrimSpace(b), canonical) {
		return empty, closed
	}
	u := engine.Upstream{Address: l.Address, TLSName: l.TLSName, Username: l.Username, Password: l.Password}
	if u.Address != allowed.Address || u.TLSName != allowed.TLSName || u.Username == "" || u.Password == "" {
		return empty, closed
	}
	if plainOrder {
		if !orderOK(u) {
			return empty, closed
		}
	} else if u.TLSName == "" || u.Validate() != nil {
		return empty, closed
	}
	return u, nil
}

// Authenticate TLS and demand an explicit Basic challenge before launching the
// core. No Proxy-Authorization is ever included in this probe.
func challenge(ctx context.Context, u engine.Upstream) error {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	conf := &tls.Config{ServerName: u.TLSName, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	d := tls.Dialer{Config: conf}
	c, e := d.DialContext(ctx, "tcp4", u.Address)
	if e != nil {
		return closed
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return closed
	}
	if _, e = io.WriteString(c, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nConnection: close\r\n\r\n"); e != nil {
		return closed
	}
	r, e := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 8192)), &http.Request{Method: "CONNECT"})
	if e != nil {
		return closed
	}
	if r.StatusCode != 407 {
		return closed
	}
	for _, v := range r.Header.Values("Proxy-Authenticate") {
		parts := strings.Fields(v)
		if len(parts) > 0 && strings.EqualFold(parts[0], "Basic") {
			return nil
		}
	}
	return closed
}

func checkBinary(path string) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return closed
	}
	f, e := os.Open(path)
	if e != nil {
		return closed
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != binarySHA {
		return closed
	}
	return nil
}

func serve(ctx context.Context, dir, path string, u engine.Upstream, env []string, ready func() error) error {
	return serveMode(ctx, dir, path, u, env, ready, false)
}
func serveMode(ctx context.Context, dir, path string, u engine.Upstream, env []string, ready func() error, plainOrder bool) error {
	// On Linux Pdeathsig is tied to the creating thread. Keep it alive for
	// the whole supervisor lifetime in addition to systemd KillMode.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e := checkBinary(path); e != nil {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || os.Geteuid() == 0 {
		return errors.New("runtime-directory")
	}
	if plainOrder {
		if !orderOK(u) || method(ctx) != nil {
			return errors.New("order-challenge")
		}
	} else if e := u.Validate(); e != nil || u.TLSName == "" || u.Username == "" || challenge(ctx, u) != nil {
		return errors.New("upstream-challenge")
	}
	id, e := engine.NewIdentity()
	if e != nil {
		return errors.New("new-identity")
	}
	var config []byte
	if plainOrder {
		config, e = orderConfig(u, id)
	} else {
		config, e = engine.Config(engine.SingBox, frontend, u, id)
	}
	if e != nil {
		return errors.New("private-config")
	}
	defer clear(config)
	makeCmd := func(parent context.Context, test bool) *exec.Cmd {
		args, err := engine.Arguments(engine.SingBox, test, dir)
		if err != nil {
			return nil
		}
		cmd := exec.CommandContext(parent, path, args...)
		tieToParent(cmd)
		cmd.Env = env
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(config)
		cmd.WaitDelay = 2 * time.Second
		return cmd
	}
	limit, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	check := makeCmd(limit, true)
	if check == nil || check.Run() != nil {
		return errors.New("core-check")
	}
	proc, stop := context.WithCancel(ctx)
	defer stop()
	cmd := makeCmd(proc, false)
	if cmd == nil || cmd.Start() != nil {
		return errors.New("core-start")
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { stop(); <-done }()
	proxy, e := id.Transport(frontend)
	if e != nil {
		return errors.New("private-peer")
	}
	for {
		select {
		case <-done:
			return errors.New("core-early-exit")
		case <-limit.Done():
			return errors.New("core-readiness")
		case <-time.After(60 * time.Millisecond):
		}
		if proxy.VerifyPeer(limit) == nil {
			break
		}
	}
	name := filepath.Join(dir, "engine-client.json")
	file, e := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errors.New("private-file")
	}
	original, e := file.Stat()
	defer func() {
		current, err := os.Lstat(name)
		if err == nil && original != nil && os.SameFile(original, current) {
			_ = os.Remove(name)
		}
	}()
	wrote := id.WriteGateIdentity(file)
	if file.Close() != nil || e != nil || wrote != nil || ready() != nil {
		return errors.New("publish-ready")
	}
	select {
	case <-done:
		return errors.New("core-stopped")
	case <-ctx.Done():
		return nil
	}
}

func notify() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return closed
	}
	sock, e := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if e != nil {
		return closed
	}
	defer sock.Close()
	_, e = sock.Write([]byte("READY=1"))
	return e
}

func run(ctx context.Context) error {
	if os.Geteuid() == 0 {
		return errors.New("user")
	}
	// Pinned by the root-owned unit separately from ociexit's expected IP.
	allowed := engine.Upstream{Address: os.Getenv("UPLINK_ADDRESS"), TLSName: os.Getenv("UPLINK_SERVER_NAME")}
	plainOrder := os.Getenv("UPLINK_PROTOCOL") == ociorder.Protocol
	if plainOrder {
		if allowed.Address != ociorder.Address || allowed.TLSName != "" || os.Getenv("UPLINK_ALLOWED_IP") != ociorder.IP || len(os.Args) != 1 {
			return errors.New("order-policy")
		}
	} else if os.Getenv("UPLINK_PROTOCOL") != "https-connect" || allowed.TLSName == "" || allowed.Validate() != nil {
		return errors.New("authority")
	}
	if len(os.Args) == 2 && os.Args[1] == "check" {
		if challenge(ctx, allowed) != nil {
			return errors.New("preflight")
		}
		fmt.Println("HTTPS CONNECT: verified certificate and Basic challenge; no credentials sent")
		return nil
	}
	if len(os.Args) != 1 {
		return errors.New("arguments")
	}
	p := os.Getenv("CREDENTIALS_DIRECTORY")
	runtimeDir := os.Getenv("RUNTIME_DIRECTORY")
	if filepath.Dir(p) != "/run/credentials" || filepath.Clean(p) != p || !strings.HasSuffix(p, ".service") || filepath.Dir(runtimeDir) != "/run" || filepath.Clean(runtimeDir) != runtimeDir || !strings.HasPrefix(filepath.Base(runtimeDir), "oci-private") {
		return errors.New("runtime-paths")
	}
	ap, err := netip.ParseAddrPort(allowed.Address)
	if err != nil || ap.Addr().String() != os.Getenv("UPLINK_ALLOWED_IP") {
		return errors.New("address")
	}
	exe, e := os.Executable()
	if e != nil {
		return errors.New("executable")
	}
	parent, e := os.Lstat(filepath.Dir(exe))
	if e != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || parent.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("binary-directory")
	}
	binary := filepath.Join(filepath.Dir(exe), "oci-sing-box")
	f, e := os.Open(filepath.Join(p, "provider"))
	if e != nil {
		return errors.New("provider-input")
	}
	up, e := parseMode(f, allowed, plainOrder)
	f.Close()
	if e != nil {
		return errors.New("provider-policy")
	}
	return serveMode(ctx, runtimeDir, binary, up, []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=" + runtimeDir}, notify, plainOrder)
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx); e != nil {
		fmt.Fprintln(os.Stderr, "CLOSED:", e)
		os.Exit(1)
	}
}
