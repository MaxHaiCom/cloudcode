// ociexit is an independent gate, never a launcher or an installer.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
)

var socketPath = "/run/ociexit/connect.sock"

var errConfig = errors.New("invalid or missing gateway configuration")

func pinned(in io.Reader, endpoint string) (*egress.Proxy, error) {
	// Supplied by the service manager through a private pipe. This identity is
	// for the loopback engine only; no residential credentials belong here.
	b, err := io.ReadAll(io.LimitReader(in, 16385))
	if err != nil || len(b) > 16384 {
		return nil, errConfig
	}
	defer clear(b)
	var identity struct{ ServerName, Certificate, Username, Password string }
	if json.Unmarshal(b, &identity) != nil {
		return nil, errConfig
	}
	p, err := egress.NewAuthenticatedProxy(endpoint, identity.ServerName, []byte(identity.Certificate), identity.Username, identity.Password)
	if err != nil {
		return nil, errConfig
	}
	return p, nil
}

func run(ctx context.Context, args []string, in io.Reader) error {
	if len(args) < 1 || (args[0] != "sample" && args[0] != "verify" && args[0] != "serve") {
		return errConfig
	}
	fs := flag.NewFlagSet("ociexit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	proxy := fs.String("proxy", "", "numeric loopback:port")
	want := fs.String("expected", "", "required public IPv4")
	uid := fs.Uint("bridge-uid", 0, "Linux client uid for serve")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errConfig
	}
	expected, e := netip.ParseAddr(*want)
	if e != nil || !egress.PublicIPv4(expected) {
		return errConfig
	}
	p, e := egress.NewProxy(*proxy)
	if e != nil {
		return errConfig
	}
	if args[0] == "serve" {
		if *uid == 0 || *uid >= 4294967295 || uint(os.Geteuid()) == *uid || !hostReady() {
			return errConfig
		}
	} else if *uid != 0 {
		return errConfig
	}
	// A one-off local sample cannot substitute for authenticated preflight.
	// verify and serve always use the identical private TLS transport.
	if args[0] != "sample" {
		p, e = pinned(in, *proxy)
		if e != nil {
			return e
		}
	}
	check := func(ctx context.Context) error {
		return dual(ctx, expected, func(ctx context.Context, host string, want netip.Addr) error {
			return echo(ctx, p, host, want)
		})
	}
	if args[0] != "serve" {
		if e := check(ctx); e != nil {
			return e
		}
		fmt.Printf("%s: two HTTPS samples matched. No service started.\n", args[0])
		return nil
	}
	g := egress.NewGate(p, 48)
	v := egress.NewVerifier(g, check)
	defer v.Pause()
	// Never let the kernel queue requests while the initial check is pending.
	if err := v.Check(ctx); err != nil {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return errors.New("private listener unavailable")
	}
	defer l.Close()
	if os.Chmod(socketPath, 0660) != nil {
		return errConfig
	}
	return serve(ctx, l, g, v, func(c *net.UnixConn) bool { return peerOK(c, uint32(*uid)) }, 5*time.Second, resolve)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "CLOSED:", err)
		os.Exit(1)
	}
}
