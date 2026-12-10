package fetch

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/alpkeskin/rota/core/internal/models"
	"golang.org/x/net/proxy"
)

var (
	errProxyConnect  = errors.New("cannot connect to the selected proxy")
	errTLS           = errors.New("TLS handshake failed")
	errProxyRejected = errors.New("invalid proxy or rejected tunnel")
)

const headerLimit = 64 << 10
const setupTimeout = 30 * time.Second

// Send uses a new HTTP/1 transport for each request. It does not follow redirects.
func (d *Destinations) Send(req *http.Request, p *models.Proxy) (*http.Response, error) {
	if req == nil || d.Check(req.URL) != nil {
		return nil, errDestination
	}
	if !validProxy(p) {
		return nil, errProxyRejected
	}
	out := req.Clone(req.Context())
	out.Host = out.URL.Host
	out.RequestURI = ""
	out.Header.Del("Proxy-Authorization")
	// The transport can detach its dial context. Keep the request deadline during setup.
	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		return openTunnel(out.Context(), out.URL, p)
	}
	t := &http.Transport{
		DialContext:            dial,
		DialTLSContext:         dial,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: headerLimit,
		ResponseHeaderTimeout:  setupTimeout,
		Protocols:              new(http.Protocols),
	}
	t.Protocols.SetHTTP1(true)
	return t.RoundTrip(out)
}

func validProxy(p *models.Proxy) bool {
	if p == nil || p.Protocol != "http" && p.Protocol != "https" && p.Protocol != "socks5" {
		return false
	}
	host, port, err := net.SplitHostPort(p.Address)
	if err != nil || !validPort(port) || p.Address != net.JoinHostPort(host, port) {
		return false
	}
	if _, err := netip.ParseAddr(host); err != nil && !validDNSName(host) {
		return false
	}
	if p.Username == nil || *p.Username == "" {
		return p.Password == nil || *p.Password == ""
	}
	if p.Protocol == "socks5" {
		return len(*p.Username) <= 255 && (p.Password == nil || len(*p.Password) <= 255)
	}
	return !strings.Contains(*p.Username, ":")
}

func openTunnel(parent context.Context, u *url.URL, p *models.Proxy) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, setupTimeout)
	defer cancel()
	endpoint, err := numericEndpoint(ctx, u)
	if err != nil {
		return nil, err
	}
	dialer := proxyTCPDialer{net.Dialer{Timeout: 5 * time.Second}}
	var raw net.Conn
	if p.Protocol == "socks5" {
		raw, err = dialSOCKS(ctx, p, endpoint, &dialer)
	} else {
		raw, err = dialer.DialContext(ctx, "tcp", p.Address)
	}
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	ready := false
	defer func() {
		if !ready {
			raw.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	conn := raw
	if p.Protocol == "https" {
		host, _, _ := net.SplitHostPort(p.Address)
		conn, err = verifiedTLS(ctx, conn, host)
		if err != nil {
			return nil, err
		}
	}
	if p.Protocol != "socks5" {
		if err := httpTunnel(conn, p, endpoint); err != nil {
			return nil, err
		}
	}
	if u.Scheme == "https" {
		conn, err = verifiedTLS(ctx, conn, u.Hostname())
		if err != nil {
			return nil, err
		}
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ready = true
	return conn, nil
}

func verifiedTLS(ctx context.Context, conn net.Conn, host string) (net.Conn, error) {
	secured := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := secured.HandshakeContext(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", errTLS, err)
	}
	return secured, nil
}

func proxyPassword(p *models.Proxy) string {
	if p.Password != nil {
		return *p.Password
	}
	return ""
}

func httpTunnel(conn net.Conn, p *models.Proxy, endpoint string) error {
	auth := ""
	if p.Username != nil && *p.Username != "" {
		token := base64.StdEncoding.EncodeToString([]byte(*p.Username + ":" + proxyPassword(p)))
		auth = "Proxy-Authorization: Basic " + token + "\r\n"
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", endpoint, endpoint, auth); err != nil {
		return err
	}
	limit := &io.LimitedReader{R: conn, N: headerLimit}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		var ne net.Error
		if limit.N > 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &ne)) {
			return err
		}
		return errProxyRejected
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: CONNECT status %d", errProxyRejected, resp.StatusCode)
	}
	if resp.ProtoMajor != 1 || reader.Buffered() != 0 {
		return errProxyRejected
	}
	return nil
}

// Only a TCP connection failure to the selected proxy permits failover.
type proxyTCPDialer struct{ net.Dialer }

func (d *proxyTCPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %w", errProxyConnect, err)
	}
	return conn, nil
}

func dialSOCKS(ctx context.Context, p *models.Proxy, endpoint string, forward *proxyTCPDialer) (net.Conn, error) {
	var auth *proxy.Auth
	if p.Username != nil && *p.Username != "" {
		auth = &proxy.Auth{User: *p.Username, Password: proxyPassword(p)}
	}
	d, err := proxy.SOCKS5("tcp", p.Address, auth, forward)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProxyRejected, err)
	}
	dialer, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errProxyRejected
	}
	conn, err := dialer.DialContext(ctx, "tcp", endpoint)
	if err == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// The SOCKS library wraps both protocol errors and I/O errors in net.OpError.
	cause := errors.Unwrap(err)
	var networkError net.Error
	if errors.Is(err, errProxyConnect) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(cause, &networkError) {
		return nil, err
	}
	return nil, fmt.Errorf("%w: %w", errProxyRejected, err)
}
