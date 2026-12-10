//go:build e2e

package fetch_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func gzipBytes(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = "fixture.pdf"
	_, err := io.WriteString(w, body)
	check(t, err)
	check(t, w.Close())
	return buf.Bytes()
}

func (s *suite) payload(t *testing.T) {
	t.Run("request limit", func(t *testing.T) {
		p := s.target.plan(valid)
		r, err := s.call("POST", "z="+url.QueryEscape(origin+p), strings.Repeat("q", (8<<20)+1), s.headers("application/pdf"))
		check(t, err)
		r.expect(t, 413, "request-too-large")
		s.count(t, p, 0)
	})
	t.Run("identity bytes with gzip accepted", func(t *testing.T) {
		body := strings.Repeat("compressible fixture data\n", 8192)
		p := s.target.plan(reply{status: 200, kind: "text/plain", body: body})
		h := s.headers("")
		h.Set("Accept-Encoding", "gzip")
		r, err := s.call("GET", "z="+url.QueryEscape(origin+p), "", h)
		check(t, err)
		r.expect(t, 200, "complete")
		hit := s.count(t, p, 1)[0]
		s.checkRoute(t, s.trace(t, r, "complete/return")[0], hit)
		if hit.header.Get("Accept-Encoding") != "gzip" || r.body != body || len(r.header.Values("Content-Encoding")) != 0 {
			t.Error("identity bytes or encoding changed")
		}
	})
	oversized := strings.Repeat("x", (16<<20)+1)
	encoded := gzipBytes(t, pdf)
	corrupt := bytes.Clone(encoded)
	// Change the checksum without truncating the gzip member or its HTTP body.
	corrupt[len(corrupt)-8] ^= 1
	for _, c := range []struct {
		name, wire, encoding string
		status               int
		class, action        string
	}{
		{"verified gzip", string(encoded), "gzip", 200, "verified", "return"},
		{"complete corrupt gzip", string(corrupt), "gzip", 502, "wrong-content", "stop"},
		{"wire size limit", oversized, "", 502, "response-too-large", "stop"},
		{"decoded size limit", string(gzipBytes(t, oversized)), "gzip", 502, "response-too-large", "stop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := reply{status: 200, kind: "application/pdf", body: c.wire, header: make(http.Header)}
			if c.encoding != "" {
				rep.header.Set("Content-Encoding", c.encoding)
			}
			p := s.target.plan(rep)
			h := s.headers("application/pdf")
			// An explicit encoding prevents the test client from decoding the response.
			h.Set("Accept-Encoding", "gzip")
			r, err := s.call("GET", "z="+url.QueryEscape(origin+p), "", h)
			check(t, err)
			r.expect(t, c.status, c.class)
			s.checkRoute(t, s.trace(t, r, c.class+"/"+c.action)[0], s.count(t, p, 1)[0])
			if c.status == 200 && (r.body != c.wire || r.header.Get("Content-Encoding") != "gzip") {
				t.Error("gzip bytes or Content-Encoding changed")
			}
		})
	}
}

func (s *suite) challengeCooldown(t *testing.T) {
	p := s.target.plan(reply{status: 429, after: "2", kind: "text/html", body: `<form><div class="g-recaptcha"></div></form>`}, valid)
	r := s.fetch(t, "GET", origin+p, "application/pdf")
	r.expect(t, 429, "captcha")
	first := s.count(t, p, 1)[0]
	s.checkRoute(t, s.trace(t, r, "captcha/stop")[0], first)
	next := s.target.plan(valid)
	r = s.fetch(t, "GET", origin+next, "application/pdf")
	r.expect(t, 200, "verified")
	h := s.count(t, next, 1)[0]
	s.checkRoute(t, s.trace(t, r, "verified/return")[0], h)
	if h.at.Sub(first.at) < 2*time.Second {
		t.Error("second request reached the origin before Retry-After")
	}
}
