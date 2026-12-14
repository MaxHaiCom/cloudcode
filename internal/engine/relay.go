package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
)

// fixedRelay grants the core access to exactly one numeric upstream. macOS
// Seatbelt can restrict localhost ports, but cannot match arbitrary remote IPs.
// Only the controller can dial the physical upstream; the core can dial only
// this authenticated TLS listener. It cannot choose a different destination.
type fixedRelay struct {
	identity                                  *Identity
	listener                                  net.Listener
	upstream                                  string
	ctx                                       context.Context
	cancel                                    context.CancelFunc
	lost, done                                chan struct{}
	once                                      sync.Once
	mu                                        sync.Mutex
	closed                                    bool
	connections                               map[net.Conn]struct{}
	slots                                     chan struct{}
	workers                                   sync.WaitGroup
	handshakeRejected, authenticationRejected atomic.Uint64
	lifetime                                  *egress.Lifetime
}

func newFixedRelay(ctx context.Context, upstream string, listener net.Listener) (*fixedRelay, error) {
	return startFixedRelay(ctx, upstream, listener, nil)
}

func startFixedRelay(ctx context.Context, upstream string, listener net.Listener, lifetime *egress.Lifetime) (*fixedRelay, error) {
	ap, err := netip.ParseAddrPort(upstream)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 || ap.String() != upstream {
		return nil, errors.New("relay requires one canonical IPv4 endpoint")
	}
	if listener == nil {
		listener, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, errors.New("private relay listener unavailable")
		}
	}
	local, err := netip.ParseAddrPort(listener.Addr().String())
	if err != nil || local.Addr() != netip.MustParseAddr("127.0.0.1") || local.Port() == 0 {
		listener.Close()
		return nil, errors.New("relay listener must be private IPv4 loopback")
	}
	i, err := NewIdentity()
	if err != nil {
		listener.Close()
		return nil, err
	}
	pair, err := tls.X509KeyPair(i.certificate, i.key)
	if err != nil {
		listener.Close()
		return nil, errors.New("relay identity unavailable")
	}
	if lifetime == nil {
		cert, parseErr := x509.ParseCertificate(pair.Certificate[0])
		if parseErr != nil {
			listener.Close()
			return nil, errors.New("relay certificate unavailable")
		}
		lifetime, err = egress.NewLifetime(cert.NotAfter.Add(-time.Minute))
		if err != nil {
			listener.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	r := &fixedRelay{identity: i, listener: listener, upstream: upstream, ctx: ctx, cancel: cancel,
		lost: make(chan struct{}), done: make(chan struct{}), connections: make(map[net.Conn]struct{}), slots: make(chan struct{}, 128), lifetime: lifetime}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	go func() {
		// The timer only schedules sampling; continuous time and every I/O decide
		// validity, including the first operation after Darwin wakes from sleep.
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				r.stop()
				return
			case <-ticker.C:
				if !r.live() {
					return
				}
			case <-r.done:
				return
			}
		}
	}()
	go func() {
		defer close(r.done)
		defer r.workers.Wait()
		defer r.stop()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case r.slots <- struct{}{}:
			default:
				c.Close()
				continue
			}
			if !r.track(c) {
				c.Close()
				<-r.slots
				continue
			}
			r.workers.Add(1)
			go func() {
				defer r.workers.Done()
				defer func() { <-r.slots; r.untrack(c); c.Close() }()
				r.serve(c, tlsConfig)
			}()
		}
	}()
	return r, nil
}

func (r *fixedRelay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.connections[c] = struct{}{}
	return true
}
func (r *fixedRelay) untrack(c net.Conn) { r.mu.Lock(); delete(r.connections, c); r.mu.Unlock() }
func (r *fixedRelay) stop() {
	r.once.Do(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.closed = true
		close(r.lost)
		r.cancel()
		r.listener.Close()
		for c := range r.connections {
			c.Close()
		}
	})
}
func (r *fixedRelay) Close() { r.stop(); <-r.done }

func (r *fixedRelay) live() bool {
	if !r.lifetime.Valid() {
		r.stop()
		return false
	}
	return r.ctx.Err() == nil
}

type relayConnection struct {
	net.Conn
	relay *fixedRelay
}

func (c *relayConnection) Read(p []byte) (int, error) {
	if !c.relay.live() {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	if !c.relay.live() {
		return 0, net.ErrClosed
	}
	return n, err
}
func (c *relayConnection) Write(p []byte) (int, error) {
	if !c.relay.live() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}
func (c *relayConnection) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Conn.Close()
}

func readRelayRequest(reader *bufio.Reader) (*http.Request, error) {
	var header []byte
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil || len(header)+len(line) > 8192 {
			return nil, errors.New("invalid relay request")
		}
		header = append(header, line...)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	return http.ReadRequest(bufio.NewReader(bytes.NewReader(header)))
}

func (r *fixedRelay) serve(raw net.Conn, config *tls.Config) {
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := tls.Server(&relayConnection{Conn: raw, relay: r}, config)
	if c.HandshakeContext(r.ctx) != nil {
		r.handshakeRejected.Add(1)
		return
	}
	reader := bufio.NewReader(c)
	q, err := readRelayRequest(reader)
	if err != nil {
		return
	}
	defer q.Body.Close()
	reply := func(status int) {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status))
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(r.identity.username+":"+r.identity.password))
	values := q.Header.Values("Proxy-Authorization")
	if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte(want)) != 1 {
		r.authenticationRejected.Add(1)
		reply(407)
		return
	}
	if q.Method != "CONNECT" || q.RequestURI != r.upstream || q.Host != r.upstream || q.Proto != "HTTP/1.1" || q.ContentLength > 0 || len(q.TransferEncoding) != 0 {
		reply(403)
		return
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	upstream, err := dialer.DialContext(r.ctx, "tcp4", r.upstream)
	if err != nil {
		reply(502)
		return
	}
	defer upstream.Close()
	if !r.track(upstream) {
		return
	}
	defer r.untrack(upstream)
	securedUpstream := &relayConnection{Conn: upstream, relay: r}
	if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		io.Copy(securedUpstream, reader)
		securedUpstream.CloseWrite()
		close(done)
	}()
	io.Copy(c, securedUpstream)
	c.CloseWrite()
	// A fully closed/failed remote must not retain the local reader indefinitely.
	raw.Close()
	<-done
}
