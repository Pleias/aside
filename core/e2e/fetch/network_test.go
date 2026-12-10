//go:build e2e

package fetch_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	ip              = "93.184.216.34"
	secondIP        = "1.1.1.1"
	secondAuthority = secondIP + ":18444"
	secondOrigin    = "https://" + secondAuthority
	origin          = "http://" + ip + ":18080"
	other           = "http://" + ip + ":18081"
	secure          = "https://" + ip + ":18443"
	trustedOrigin   = "https://" + ip + ":18444"
	trustedOther    = "https://" + ip + ":18445"
	pdf             = "%PDF-1.7\nfixture\n%%EOF\n"
	privateBody     = "body-canary-761b"
	privateQuery    = "query-canary-8ee2"
)

type reply struct {
	status                             int
	body, kind, location, after, fault string
	header                             http.Header
	arrived, canceled                  chan struct{}
}

var valid = reply{status: 200, body: pdf, kind: "application/pdf"}

type hit struct {
	proxy                     int
	method, host, query, body string
	header                    http.Header
	at                        time.Time
}
type route struct {
	replies []reply
	hits    []hit
}
type fixture struct {
	mu       sync.Mutex
	routes   map[string]*route
	denied   int
	connects atomic.Int64
}

func newFixture() *fixture { return &fixture{routes: make(map[string]*route)} }
func (f *fixture) plan(rs ...reply) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := "/case/" + strconv.Itoa(len(f.routes)+1)
	f.routes[p] = &route{replies: rs}
	return p
}
func (f *fixture) hits(path string) []hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hit(nil), f.routes[path].hits...)
}
func (f *fixture) serve(i int, w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", 400)
		return
	}
	f.mu.Lock()
	p := f.routes[r.URL.Path]
	if p == nil {
		f.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	idx := len(p.hits)
	p.hits = append(p.hits, hit{i, r.Method, r.Host, r.URL.RawQuery, string(b), r.Header.Clone(), time.Now()})
	resp := p.replies[min(idx, len(p.replies)-1)]
	f.mu.Unlock()
	if resp.arrived != nil && idx == 0 {
		close(resp.arrived)
		select {
		case <-r.Context().Done():
			close(resp.canceled)
		case <-time.After(35 * time.Second):
		}
		return
	}
	if resp.fault != "" {
		conn, bw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		switch resp.fault {
		case "partial":
			fmt.Fprint(bw, "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 4096\r\n\r\n%PDF-1.")
			bw.Flush()
		case "invalid-status-line":
			fmt.Fprint(bw, "This is not an HTTP response.\r\n\r\n")
			bw.Flush()
		}
		return
	}
	for key, values := range resp.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.Header().Set("Content-Type", resp.kind)
	w.Header().Set("Set-Cookie", "upstream=cookie")
	w.Header().Set("ETag", `"fixture-revision"`)
	if resp.location != "" {
		w.Header().Set("Location", resp.location)
	}
	if resp.after != "" {
		w.Header().Set("Retry-After", resp.after)
	}
	if resp.header.Get("Connection") != "" {
		// Write the field directly. The Go server replaces it when the request asks to close.
		conn, bw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer conn.Close()
		fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\n", resp.status, http.StatusText(resp.status))
		w.Header().Set("Content-Length", strconv.Itoa(len(resp.body)))
		w.Header().Write(bw)
		fmt.Fprint(bw, "\r\n", resp.body)
		bw.Flush()
		return
	}
	w.WriteHeader(resp.status)
	io.WriteString(w, resp.body)
}

type proxyConfig struct{ addr, scheme, user, password string }

const proxyUser = "fetch-e2e-proxy"

var proxyPass = rand.Text()
var proxyBasic = base64.StdEncoding.EncodeToString([]byte(proxyUser + ":" + proxyPass))

// The exit uses exact authority matches. It never resolves a request hostname.
func startProxy(t *testing.T, f *fixture, i int) proxyConfig {
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(i, w, r) })
	plain := httptest.NewServer(target)
	trusted, err := trustedIdentity()
	check(t, err)
	unknown, err := newIdentity()
	check(t, err)
	trustedTarget := tlsTarget(t, target, trusted.server)
	unknownTarget := tlsTarget(t, target, unknown.server)
	t.Cleanup(plain.Close)
	destinations := map[string]string{
		secondAuthority: trustedTarget.Listener.Addr().String(),
		ip + ":18080":   plain.Listener.Addr().String(), ip + ":18081": plain.Listener.Addr().String(),
		ip + ":18445": trustedTarget.Listener.Addr().String(), ip + ":18443": unknownTarget.Listener.Addr().String(), ip + ":18444": trustedTarget.Listener.Addr().String(),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.connects.Add(1)
		if i == 1 && (r.TLS == nil || r.Header.Get("Proxy-Authorization") != "Basic "+proxyBasic) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="fetch fixture"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		addr, ok := destinations[r.Host]
		if !ok || r.Method != http.MethodConnect || r.RequestURI != r.Host {
			f.mu.Lock()
			f.denied++
			f.mu.Unlock()
			http.Error(w, "destination denied", http.StatusForbidden)
			return
		}
		up, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			http.Error(w, "target unavailable", http.StatusBadGateway)
			return
		}
		defer up.Close()
		down, bw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		fmt.Fprint(bw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if bw.Flush() != nil {
			return
		}
		go func() { io.Copy(up, bw.Reader); up.Close() }()
		io.Copy(down, up)
	})
	if i == 1 {
		proxy := tlsTarget(t, handler, trusted.server)
		return proxyConfig{proxy.Listener.Addr().String(), "https", proxyUser, proxyPass}
	}
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	return proxyConfig{addr: proxy.Listener.Addr().String(), scheme: "http"}
}

type result struct {
	status int
	header http.Header
	body   string
}

func (s *suite) call(method, query, body string, h http.Header) (result, error) {
	req, err := http.NewRequest(method, s.base+"/api/v0/fetch?"+query, strings.NewReader(body))
	if err != nil {
		return result{}, err
	}
	req.Header = h.Clone()
	resp, err := s.client.Do(req)
	if err != nil {
		return result{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return result{resp.StatusCode, resp.Header, string(b)}, err
}
func (s *suite) headers(accept string) http.Header {
	h := http.Header{"Z-Authorization": {"Bearer " + s.token}}
	if accept != "" {
		h.Set("Accept", accept)
	}
	return h
}
func (s *suite) fetch(t *testing.T, method, target, accept string) result {
	t.Helper()
	r, err := s.call(method, "z="+url.QueryEscape(target), "", s.headers(accept))
	check(t, err)
	return r
}
func (r result) expect(t *testing.T, status int, class string) {
	t.Helper()
	if r.status != status || r.header.Get("X-Fetch-Class") != class {
		t.Fatalf("got %d %q, want %d %q", r.status, r.header.Get("X-Fetch-Class"), status, class)
	}
	if len(r.header.Values("Set-Cookie")) != 0 {
		t.Error("upstream cookie reached the caller")
	}
}
func (s *suite) count(t *testing.T, path string, n int) []hit {
	t.Helper()
	hits := s.target.hits(path)
	if len(hits) != n {
		t.Fatalf("target received %d requests, want %d", len(hits), n)
	}
	secrets := append([]string{proxyPass, proxyBasic, s.adminJWT}, s.secrets...)
	for _, h := range hits {
		if len(h.header.Values("Z-Authorization")) != 0 {
			t.Fatal("service header reached target")
		}
		for _, values := range h.header {
			for _, v := range values {
				for _, secret := range secrets {
					if strings.Contains(v, secret) {
						t.Fatal("service credential reached target")
					}
				}
			}
		}
	}
	return hits
}

type identity struct {
	root   []byte
	server tls.Certificate
}

// The system verifier caches its roots for the lifetime of the test process.
var trustedIdentity = sync.OnceValues(newIdentity)

func trustFixtureRoot(t *testing.T) {
	id, err := trustedIdentity()
	check(t, err)
	file := filepath.Join(t.TempDir(), "fixture-ca.pem")
	check(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.root}), 0600))
	t.Setenv("SSL_CERT_FILE", file)
}

func newIdentity() (identity, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return identity{}, err
	}
	ca := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, &ca, &ca, pub, key)
	if err != nil {
		return identity{}, err
	}
	leafPub, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return identity{}, err
	}
	leaf := x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP(ip), net.ParseIP(secondIP), net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &ca, leafPub, key)
	if err != nil {
		return identity{}, err
	}
	return identity{root: root, server: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}}, nil
}

func tlsTarget(t *testing.T, handler http.Handler, cert tls.Certificate) *httptest.Server {
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
