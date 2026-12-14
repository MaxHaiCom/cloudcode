// Package egress implements the host-owned exit gate. It never opens a socket
// to a guest-selected destination; only the configured loopback proxy is dialed.
package egress

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Conservative IPv4-only policy. IPv6, special-use networks and mapped IPv6
// are denied rather than silently falling back to host routing or DNS.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func PublicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func Destination(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !PublicIPv4(ap.Addr()) || ap.Port() == 0 {
		return errors.New("destination must be a public numeric IPv4 endpoint")
	}
	return nil
}

type Dialer interface {
	DialContext(context.Context, string) (net.Conn, error)
}

// Proxy is immutable. NewProxy retains the external diagnostic proxy transport;
// NewAuthenticatedProxy pins a particular private engine's TLS identity. Neither
// constructor proves process ownership or upstream routing by itself.
type Proxy struct {
	endpoint      string
	tlsConfig     *tls.Config
	authorization string
}

func (p *Proxy) String() string   { return "[private proxy transport]" }
func (p *Proxy) GoString() string { return p.String() }

// VerifyPeer proves only the fixed local server's TLS identity. It sends no
// CONNECT request, credentials or upstream traffic and is not an exit probe.
func (p *Proxy) VerifyPeer(ctx context.Context) error {
	if p.tlsConfig == nil {
		return errors.New("proxy has no pinned peer identity")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.endpoint)
	if err != nil {
		return errors.New("private proxy peer unavailable")
	}
	defer c.Close()
	secured := tls.Client(c, p.tlsConfig)
	if err = secured.HandshakeContext(ctx); err != nil {
		return errors.New("private proxy peer verification failed")
	}
	return nil
}

// Status only; no reason phrase or response header is retained.
type ProxyStatusError struct{ Code int }

func (e *ProxyStatusError) Error() string { return "CONNECT rejected: " + strconv.Itoa(e.Code) }

func NewProxy(endpoint string) (*Proxy, error) {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, errors.New("proxy must be an explicit numeric loopback endpoint")
	}
	return &Proxy{endpoint: endpoint}, nil
}

// NewAuthenticatedProxy authenticates the loopback server before sending any
// CONNECT target or client credential. Its single private trust root and exact
// certificate pin never change during a run. No system trust store is modified.
// Callers must supply fresh random credentials and a fresh certificate for each
// engine run; replacing an engine requires constructing a new Proxy.
func NewAuthenticatedProxy(endpoint, serverName string, certificatePEM []byte, username, password string) (*Proxy, error) {
	p, err := NewProxy(endpoint)
	if err != nil {
		return nil, err
	}
	if len(serverName) == 0 || len(serverName) > 253 || strings.ContainsAny(serverName, "\r\n\x00 /:") || !proxyToken(username) || !proxyToken(password) {
		return nil, errors.New("invalid private proxy identity")
	}
	if len(certificatePEM) > 65536 {
		return nil, errors.New("private proxy certificate too large")
	}
	block, rest := pem.Decode(certificatePEM)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("private proxy requires exactly one certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || certificate.VerifyHostname(serverName) != nil {
		return nil, errors.New("invalid private proxy certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	pin := sha256.Sum256(certificate.Raw)
	p.tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: pool,
		NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != pin {
				return errors.New("private proxy certificate changed")
			}
			return nil
		},
	}
	p.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	return p, nil
}

func proxyToken(value string) bool {
	if len(value) < 32 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (p *Proxy) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if err := Destination(target); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.endpoint)
	if err != nil {
		return nil, fmt.Errorf("proxy unavailable: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	// Closing on cancellation interrupts CONNECT reads as well as the TCP dial.
	socket := c // cancellation closes the same socket while TLS is being wrapped
	stop := context.AfterFunc(ctx, func() { socket.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if p.tlsConfig != nil {
		secured := tls.Client(socket, p.tlsConfig)
		if err = secured.HandshakeContext(ctx); err != nil {
			return nil, errors.New("private proxy TLS identity verification failed")
		}
		c = secured
	}
	auth := ""
	if p.authorization != "" {
		auth = "Proxy-Authorization: " + p.authorization + "\r\n"
	}
	if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, auth); err != nil {
		return nil, err
	}
	reader := bufio.NewReaderSize(c, 4096)
	// Cap proxy response headers, without limiting the tunnel that follows.
	var size int
	lineBytes, err := reader.ReadSlice('\n')
	line := string(lineBytes)
	if err != nil {
		return nil, err
	}
	size += len(line)
	var version string
	var code int
	if _, err = fmt.Sscanf(line, "%s %d", &version, &code); err != nil {
		return nil, errors.New("invalid CONNECT response")
	}
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		return nil, errors.New("invalid CONNECT version")
	}
	for {
		lineBytes, err = reader.ReadSlice('\n')
		line = string(lineBytes)
		size += len(line)
		if err != nil {
			return nil, err
		}
		if size > 16384 {
			return nil, errors.New("CONNECT headers too large")
		}
		if line == "\r\n" {
			break
		}
	}
	if code != 200 {
		return nil, &ProxyStatusError{Code: code}
	}
	if !stop() || ctx.Err() != nil {
		return nil, context.Canceled
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return &bufferedConn{Conn: c, reader: reader}, nil
}
