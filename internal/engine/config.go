// Package engine constructs private, single-route proxy core configurations.
// It does not adopt a running proxy or change host networking. Lifecycle and
// secret persistence must be supplied by the manager before production use.
package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/egress"
)

type Kind string

const (
	SingBox Kind = "sing-box"
	Mihomo  Kind = "mihomo"
)

// Upstream is intentionally a typed HTTP(S) CONNECT endpoint. It cannot import
// arbitrary core rules, providers, scripts, control APIs or DIRECT fallbacks.
// Address is numeric to avoid using the host resolver. TLSName authenticates
// HTTPS endpoints without changing where the TCP connection is made.
type Upstream struct {
	Address  string
	TLSName  string
	Username string `json:"-"`
	Password string `json:"-"`
}

func (u Upstream) String() string   { return "[private upstream]" }
func (u Upstream) GoString() string { return u.String() }

func (u Upstream) Validate() error {
	if egress.Destination(u.Address) != nil {
		return errors.New("upstream requires a public numeric IPv4 endpoint")
	}
	if (u.Username == "") != (u.Password == "") || !credential(u.Username) || !credential(u.Password) || strings.Contains(u.Username, ":") {
		return errors.New("invalid upstream credentials")
	}
	if u.TLSName != "" && !dnsName(u.TLSName) {
		return errors.New("invalid upstream TLS name")
	}
	if u.Username != "" && u.TLSName == "" {
		return errors.New("authenticated public upstream requires TLS")
	}
	return nil
}

func credential(s string) bool {
	if len(s) > 1024 {
		return false
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func dnsName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Identity is fresh per engine run. Private material only enters the core over
// its configuration pipe. Formatting must not expose a password or private key.
type Identity struct {
	name, username, password string
	certificate, key         []byte
}

func (i *Identity) String() string   { return "[private engine identity]" }
func (i *Identity) GoString() string { return i.String() }

func NewIdentity() (*Identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("engine identity generation failed")
	}
	material := make([]byte, 80)
	if _, err = rand.Read(material); err != nil {
		return nil, errors.New("engine entropy unavailable")
	}
	i := &Identity{
		name:     hex.EncodeToString(material[:16]) + ".engine.invalid",
		username: base64.RawURLEncoding.EncodeToString(material[16:48]),
		password: base64.RawURLEncoding.EncodeToString(material[48:]),
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(material[:16]),
		Subject:      pkix.Name{CommonName: i.name}, DNSNames: []string{i.name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, errors.New("engine certificate generation failed")
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("engine private key encoding failed")
	}
	i.certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	i.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	return i, nil
}

func (i *Identity) Transport(endpoint string) (*egress.Proxy, error) {
	if i == nil {
		return nil, errors.New("missing engine identity")
	}
	return egress.NewAuthenticatedProxy(endpoint, i.name, i.certificate, i.username, i.password)
}

// Config returns private JSON, accepted by both pinned cores. The caller must
// pipe it to stdin; never put it in argv, logs, public manifests or environment.
// Supported stable formats are sing-box 1.14.4 and mihomo 1.19.34; validating the
// binary and running that exact core's config check remains the owner's duty.
func Config(kind Kind, listener string, upstream Upstream, identity *Identity) ([]byte, error) {
	ap, err := netip.ParseAddrPort(listener)
	if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() == 0 {
		return nil, errors.New("engine listener requires 127.0.0.1 and an explicit port")
	}
	if err = upstream.Validate(); err != nil {
		return nil, err
	}
	if _, err = identity.Transport(listener); err != nil {
		return nil, err
	}
	return encode(kind, ap, upstream, identity)
}

func encode(kind Kind, listener netip.AddrPort, upstream Upstream, i *Identity) ([]byte, error) {
	return encodeWithRelay(kind, listener, upstream, i, "", nil)
}

// The relay is a transport hop to the one configured physical upstream, never a
// routing alternative. Its identity is unrelated to the VM-facing identity.
func encodeWithRelay(kind Kind, listener netip.AddrPort, upstream Upstream, i *Identity, relay string, relayIdentity *Identity) ([]byte, error) {
	ap, err := netip.ParseAddrPort(upstream.Address)
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
		return nil, errors.New("invalid numeric upstream")
	}
	var hop netip.AddrPort
	if relay != "" {
		hop, err = netip.ParseAddrPort(relay)
		if err != nil || hop.Addr() != netip.MustParseAddr("127.0.0.1") || hop.Port() == 0 || relayIdentity == nil {
			return nil, errors.New("invalid private relay")
		}
	}
	var config any
	switch kind {
	case SingBox:
		out := map[string]any{"type": "http", "tag": "upstream", "server": ap.Addr().String(), "server_port": ap.Port(), "username": upstream.Username, "password": upstream.Password}
		if upstream.TLSName != "" {
			out["tls"] = map[string]any{"enabled": true, "server_name": upstream.TLSName, "min_version": "1.2", "insecure": false}
		}
		outbounds := []any{out}
		if relay != "" {
			out["detour"] = "owned-relay"
			outbounds = append(outbounds, map[string]any{"type": "http", "tag": "owned-relay", "server": "127.0.0.1", "server_port": hop.Port(),
				"username": relayIdentity.username, "password": relayIdentity.password,
				"tls": map[string]any{"enabled": true, "server_name": relayIdentity.name, "min_version": "1.3", "insecure": false, "certificate": string(relayIdentity.certificate)}})
		}
		config = map[string]any{
			"log": map[string]any{"disabled": true},
			"inbounds": []any{map[string]any{"type": "http", "tag": "private", "listen": "127.0.0.1", "listen_port": listener.Port(), "set_system_proxy": false,
				"users": []any{map[string]string{"username": i.username, "password": i.password}},
				"tls":   map[string]any{"enabled": true, "min_version": "1.3", "alpn": []string{"http/1.1"}, "certificate": string(i.certificate), "key": string(i.key)}}},
			"outbounds": outbounds, "route": map[string]any{"final": "upstream"},
		}
	case Mihomo:
		out := map[string]any{"name": "upstream", "type": "http", "server": ap.Addr().String(), "port": ap.Port(), "username": upstream.Username, "password": upstream.Password}
		if upstream.TLSName != "" {
			out["tls"], out["sni"], out["skip-cert-verify"] = true, upstream.TLSName, false
		}
		proxies := []any{out}
		if relay != "" {
			out["dialer-proxy"] = "owned-relay"
			block, _ := pem.Decode(relayIdentity.certificate)
			if block == nil {
				return nil, errors.New("invalid private relay certificate")
			}
			pin := sha256.Sum256(block.Bytes)
			proxies = append(proxies, map[string]any{"name": "owned-relay", "type": "http", "server": "127.0.0.1", "port": hop.Port(),
				"username": relayIdentity.username, "password": relayIdentity.password,
				"tls": true, "sni": relayIdentity.name, "skip-cert-verify": false, "fingerprint": hex.EncodeToString(pin[:])})
		}
		config = map[string]any{
			"mode": "rule", "log-level": "silent", "ipv6": false, "allow-lan": false,
			"external-controller": "", "external-controller-unix": "", "external-controller-pipe": "",
			"skip-auth-prefixes": []string{}, "geo-auto-update": false, "find-process-mode": "off",
			"profile": map[string]any{"store-selected": false, "store-fake-ip": false},
			"dns":     map[string]any{"enable": false}, "tun": map[string]any{"enable": false},
			"listeners": []any{map[string]any{"name": "private", "type": "http", "listen": "127.0.0.1", "port": listener.Port(),
				"users":       []any{map[string]string{"username": i.username, "password": i.password}},
				"certificate": string(i.certificate), "private-key": string(i.key)}},
			"proxies": proxies, "rules": []string{"MATCH,upstream"},
		}
	default:
		return nil, errors.New("unsupported proxy core")
	}
	return json.Marshal(config)
}

// Arguments use each pinned core's stdin mode. No credential is placed in argv.
func Arguments(kind Kind, check bool, privateDirectory string) ([]string, error) {
	if !filepath.IsAbs(privateDirectory) || filepath.Clean(privateDirectory) != privateDirectory || privateDirectory == "/" || strings.ContainsRune(privateDirectory, 0) {
		return nil, errors.New("core requires an explicit private working directory")
	}
	switch kind {
	case SingBox:
		command := "run"
		if check {
			command = "check"
		}
		return []string{command, "-D", privateDirectory, "-c", "stdin"}, nil
	case Mihomo:
		args := []string{"-d", privateDirectory, "-f", "-"}
		if check {
			args = append(args, "-t")
		}
		return args, nil
	default:
		return nil, errors.New("unsupported proxy core")
	}
}
