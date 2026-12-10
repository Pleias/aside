//go:build e2e

package fetch_test

import (
	"encoding/csv"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type csvCase struct{ name, label string }

func cases(t *testing.T) []csvCase {
	t.Helper()
	f, err := os.Open("../../../docs/scraping/scraping_targets.csv")
	check(t, err)
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	check(t, err)
	if len(rows) < 2 {
		t.Fatal("CSV has no cases")
	}
	name, label := slices.Index(rows[0], "Name"), slices.Index(rows[0], "Scrape Status")
	if name < 0 || label < 0 {
		t.Fatal("missing CSV headers")
	}
	var out []csvCase
	for _, row := range rows[1:] {
		c := csvCase{row[name], row[label]}
		switch c.label {
		case "easily scrapeable", "bot-wall", "login", "captcha", "unverified", "not applicable":
		default:
			t.Fatalf("%s: unknown Scrape Status %q", c.name, c.label)
		}
		out = append(out, c)
	}
	return out
}
func TestFetch(t *testing.T) {
	cs := cases(t)
	s := start(t, "")
	easy := slices.IndexFunc(cs, func(c csvCase) bool { return c.label == "easily scrapeable" })
	if easy < 0 {
		t.Fatal("missing easily scrapeable case")
	}
	t.Run("failed TCP/"+cs[easy].name, func(t *testing.T) {
		p := s.target.plan(valid)
		r := s.fetch(t, "GET", origin+p, "application/pdf")
		r.expect(t, 200, "verified")
		h := s.count(t, p, 1)[0]
		a := s.trace(t, r, "proxy-connect/retry-other", "verified/return")
		if proxyID(a[0]) != strconv.Itoa(s.dead) {
			t.Error("first attempt did not select the closed port")
		}
		s.checkRoute(t, a[1], h)
	})
	_, err := s.db.Pool.Exec(t.Context(), "UPDATE proxies SET status='failed' WHERE id=$1", s.dead)
	check(t, err)
	t.Run("api keys", s.apiKeys)
	t.Run("target credentials", s.targetCredentials)
	t.Run("CORS", s.keyCORS)
	missing := false
	for _, c := range cs {
		t.Run("csv/"+c.name, func(t *testing.T) {
			resp := valid
			status, class, action := 200, "verified", "return"
			switch c.label {
			case "not applicable":
				t.Skip("CSV marks this source as not applicable")
			case "bot-wall":
				resp = reply{status: 200, kind: "text/html", body: `<title>Checking your browser</title><form id="challenge-form"></form>`}
				status, class, action = 502, "bot-wall", "stop"
			case "captcha":
				resp = reply{status: 200, kind: "text/html", body: `<form><div class="g-recaptcha"></div></form>`}
				status, class, action = 502, "captcha", "stop"
			case "login":
				resp = reply{status: 401, kind: "text/html", body: `<form><input type="password"></form>`}
				status, class, action = 401, "login", "stop"
			case "unverified":
				// Use both local outcomes. The label does not predict either one.
				missing = !missing
				if missing {
					resp = reply{status: 404}
					status, class, action = 404, "missing-document", "stop"
				}
			}
			p := s.target.plan(resp)
			r := s.fetch(t, "GET", origin+p, "application/pdf")
			r.expect(t, status, class)
			if status == 200 && r.body != pdf {
				t.Error("PDF bytes changed")
			}
			h := s.count(t, p, 1)[0]
			s.checkRoute(t, s.trace(t, r, class+"/"+action)[0], h)
		})
	}
	var healthy int
	check(t, s.db.Pool.QueryRow(t.Context(), `SELECT count(*) FROM proxies WHERE id IN ($1,$2) AND status IN ('active','idle')`, s.live[0], s.live[1]).Scan(&healthy))
	if healthy != 2 {
		t.Error("document failures changed proxy health")
	}
	t.Run("forward", s.forward)
	t.Run("payload", s.payload)
	t.Run("validation", s.validation)
	t.Run("invalid upstream response", func(t *testing.T) {
		p := s.target.plan(reply{fault: "invalid-status-line"}, valid)
		r := s.fetch(t, "GET", origin+p, "")
		r.expect(t, 502, "upstream-error")
		s.checkRoute(t, s.trace(t, r, "upstream-error/stop")[0], s.count(t, p, 1)[0])
	})
	t.Run("trusted TLS", func(t *testing.T) {
		var seen [2]bool
		for range s.live {
			p := s.target.plan(valid)
			r := s.fetch(t, "GET", trustedOrigin+p, "application/pdf")
			r.expect(t, 200, "verified")
			if r.body != pdf {
				t.Error("TLS response bytes changed")
			}
			h := s.count(t, p, 1)[0]
			s.checkRoute(t, s.trace(t, r, "verified/return")[0], h)
			seen[h.proxy] = true
		}
		if !seen[0] || !seen[1] {
			t.Error("TLS target did not receive a request through each proxy")
		}
	})
	t.Run("429 challenge", s.challengeCooldown)
	t.Run("retry", s.retry)
	t.Run("cancellation", s.cancelRequest)
	t.Run("redirect", s.redirect)
	t.Run("cooldown", s.cooldown)
	t.Run("shared deadline", s.deadline)
	t.Run("no proxy", func(t *testing.T) {
		_, err := s.db.Pool.Exec(t.Context(), "UPDATE proxies SET status='failed'")
		check(t, err)
		p := s.target.plan(valid)
		r := s.fetch(t, "GET", secure+p, "")
		r.expect(t, 503, "no-proxy")
		s.trace(t, r, "no-proxy/stop")
		s.count(t, p, 0)
	})
	if os.Getenv("FETCH_E2E_CADDY") != "" {
		t.Run("edge error redaction", func(t *testing.T) {
			s.stopAPI()
			p := s.target.plan(valid)
			h := s.headers("")
			h.Set("Authorization", "Bearer "+s.adminJWT)
			h.Set("X-API-Key", targetKey)
			r, err := s.call("GET", "z="+url.QueryEscape(trustedOrigin+p+"?secret="+privateQuery), "", h)
			check(t, err)
			if r.status != 502 {
				t.Errorf("Caddy returned %d for the stopped API", r.status)
			}
			s.count(t, p, 0)
			// Suite cleanup also checks the edge error log for the query and token.
		})
	}
}
func (s *suite) forward(t *testing.T) {
	rep := valid
	rep.header = http.Header{"Content-Language": {"en", "es"}, "Connection": {"Accept-Ranges"}, "Accept-Ranges": {"bytes"}}
	p := s.target.plan(rep)
	q := "a=1&a=2&v=%2B&secret=" + privateQuery
	b := "\x00\xff" + privateBody
	h := s.headers("application/pdf")
	h.Add("X-Multi", "first")
	h.Add("X-Multi", "second")
	h.Set("Connection", "X-Hop")
	h.Set("X-Hop", "remove")
	h.Set("X-Forwarded-For", "fixture")
	h.Set("Forwarded", "for=fixture")
	h.Set("Proxy-Authorization", "Basic fixture")
	r, err := s.call("POST", "z="+url.QueryEscape(origin+p+"?"+q), b, h)
	check(t, err)
	r.expect(t, 200, "verified")
	if r.body != pdf || r.header.Get("ETag") != `"fixture-revision"` {
		t.Error("response bytes or ETag changed")
	}
	if languages := r.header.Values("Content-Language"); !slices.Equal(languages, []string{"en", "es"}) {
		t.Errorf("unexpected Content-Language values: %q", languages)
	}
	if len(r.header.Values("Accept-Ranges")) != 0 {
		t.Error("forwarded connection-nominated Accept-Ranges")
	}
	v := s.count(t, p, 1)[0]
	if v.host != ip+":18080" || v.query != q || v.body != b || v.method != "POST" || !slices.Equal(v.header.Values("X-Multi"), []string{"first", "second"}) || v.header.Get("Accept") != "application/pdf" {
		t.Error("target received different request data")
	}
	for _, key := range []string{"X-Hop", "X-Forwarded-For", "Forwarded", "Proxy-Authorization", "Authorization"} {
		if v.header.Get(key) != "" {
			t.Errorf("target received %s", key)
		}
	}
	s.checkRoute(t, s.trace(t, r, "verified/return")[0], v)
	for _, method := range []string{"HEAD", "GET"} {
		p := s.target.plan(valid)
		accept := ""
		if method == "HEAD" {
			accept = "application/pdf"
		}
		r := s.fetch(t, method, origin+p, accept)
		r.expect(t, 200, "complete")
		if method == "HEAD" && r.body != "" || method == "GET" && r.body != pdf {
			t.Error("incorrect response body")
		}
		if s.count(t, p, 1)[0].method != method {
			t.Error("method changed")
		}
		s.trace(t, r, "complete/return")
	}
}
func (s *suite) validation(t *testing.T) {
	s.rejected(t, secondOrigin, s.headers(""), 403, "destination-denied")
	p := s.target.plan(valid)
	z := "z=" + url.QueryEscape(origin+p)
	for _, q := range []string{"", "z=", z + "&" + z, z + "&extra=1", "z=%zz", "z=%2Frelative", "z=" + url.QueryEscape(origin+p+"#")} {
		r, err := s.call("GET", q, "", s.headers(""))
		check(t, err)
		if r.status < 400 || r.status >= 500 {
			t.Errorf("invalid z: got %d", r.status)
		}
	}
	for _, method := range []string{"PUT", "DELETE", "OPTIONS"} {
		r, err := s.call(method, z, "", s.headers(""))
		check(t, err)
		r.expect(t, 405, "method-not-allowed")
	}
	s.count(t, p, 0)
	for _, dst := range []string{"http://127.0.0.1:18080", "http://localhost:18080", "http://[::1]:18080", "http://169.254.169.254", "http://" + ip + ":18082", "http://user:pass@" + ip + ":18080"} {
		r := s.fetch(t, "GET", dst+p, "")
		if r.status < 400 || r.status >= 500 || r.header.Get("X-Fetch-Class") != "destination-denied" {
			t.Errorf("destination rejection for %s: got %d %q", dst, r.status, r.header.Get("X-Fetch-Class"))
		}
	}
	s.count(t, p, 0)
	p = s.target.plan(valid)
	r := s.fetch(t, "GET", secure+p, "application/pdf")
	r.expect(t, 502, "tls-failure")
	s.trace(t, r, "tls-failure/stop")
	s.count(t, p, 0)
	for _, v := range []string{"not a PDF\n%%EOF", "%PDF-1.7\ntruncated"} {
		p := s.target.plan(reply{status: 200, body: v, kind: "application/pdf"})
		r := s.fetch(t, "GET", origin+p, "application/pdf")
		r.expect(t, 502, "wrong-content")
		s.trace(t, r, "wrong-content/stop")
		s.count(t, p, 1)
	}
	p = s.target.plan(reply{status: 403, body: "Forbidden"})
	r = s.fetch(t, "GET", origin+p, "")
	r.expect(t, 403, "access-denied")
	s.trace(t, r, "access-denied/stop")
	s.count(t, p, 1)
	html := "<html><script>alert(1)</script></html>"
	p = s.target.plan(reply{status: 200, body: html, kind: "text/html"})
	r = s.fetch(t, "GET", origin+p, "")
	r.expect(t, 200, "complete")
	s.count(t, p, 1)
	if r.body != html {
		t.Error("HTML bytes changed")
	}
	if !strings.HasPrefix(strings.ToLower(r.header.Get("Content-Disposition")), "attachment") && !(r.header.Get("X-Content-Type-Options") == "nosniff" && !strings.Contains(strings.ToLower(r.header.Get("Content-Type")), "html") && r.header.Get("Content-Type") != "") {
		t.Error("caller can render active upstream HTML")
	}
}
func (s *suite) retry(t *testing.T) {
	for _, c := range []struct {
		name, method string
		bad          reply
		class        string
		recover      bool
		status       int
	}{
		{"partial recovery", "GET", reply{fault: "partial"}, "interrupted", true, 200},
		{"temporary recovery", "GET", reply{status: 503}, "temporary-upstream", true, 200},
		{"partial exhaustion", "GET", reply{fault: "partial"}, "interrupted", false, 502},
		{"temporary exhaustion", "GET", reply{status: 503}, "temporary-upstream", false, 503},
		{"temporary exhaustion head", "HEAD", reply{status: 503}, "temporary-upstream", false, 503},
		{"lost POST", "POST", reply{fault: "drop"}, "interrupted", false, 502},
		{"temporary POST", "POST", reply{status: 503}, "temporary-upstream", false, 503},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs := []reply{c.bad}
			n := 3
			class := c.class
			if c.recover {
				rs = append(rs, valid)
				n = 2
				class = "verified"
			}
			if c.method == "POST" {
				n = 1
			}
			p := s.target.plan(rs...)
			body := ""
			if c.method != "HEAD" {
				body = privateBody + "\x00\xff"
			}
			r, err := s.call(c.method, "z="+url.QueryEscape(origin+p), body, s.headers("application/pdf"))
			check(t, err)
			r.expect(t, c.status, class)
			hs := s.count(t, p, n)
			steps := make([]string, n)
			for i := range steps {
				steps[i] = c.class + "/retry-same"
			}
			steps[n-1] = class + "/stop"
			if c.recover {
				steps[n-1] = class + "/return"
			}
			a := s.trace(t, r, steps...)
			for i, h := range hs {
				s.checkRoute(t, a[i], h)
				if h.proxy != hs[0].proxy || h.method != c.method || h.body != body {
					t.Error("retry changed proxy, method, or body")
				}
				if i > 0 && h.at.Sub(hs[i-1].at) < 10*time.Millisecond {
					t.Error("retry did not back off")
				}
			}
		})
	}
}
func (s *suite) redirect(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST"} {
		p := s.target.plan(valid)
		from := s.target.plan(reply{status: 307, location: trustedOther + p})
		h := s.headers("")
		h.Set("Cookie", "origin_secret=value")
		h.Set("X-API-Key", targetKey)
		h.Set("Authorization", "Bearer "+targetAuth)
		r, err := s.call(method, "z="+url.QueryEscape(trustedOrigin+from), "", h)
		check(t, err)
		first := s.count(t, from, 1)[0]
		if first.header.Get("Authorization") != "Bearer "+targetAuth || first.header.Get("X-API-Key") != targetKey {
			t.Fatal("first origin did not receive target credentials")
		}
		if method == "POST" {
			s.count(t, p, 0)
			continue
		}
		r.expect(t, 200, "complete")
		hit := s.count(t, p, 1)[0]
		if hit.method != method || hit.host != ip+":18445" {
			t.Fatal("redirect method or Host changed")
		}
		for _, key := range []string{"Cookie", "Authorization", "X-API-Key"} {
			if hit.header.Get(key) != "" {
				t.Errorf("redirect forwarded %s across origins", key)
			}
		}
		rows := s.attempts(t, r.header.Get("X-Request-ID"))
		if len(rows) != 2 || rows[0].Attempt != 1 || rows[0].Action != "redirect" || rows[1].Attempt != 2 || rows[1].Class != "complete" || rows[1].Action != "return" {
			t.Fatal("missing redirect or return attempt")
		}
		s.checkRoute(t, rows[0], first)
		s.checkRoute(t, rows[1], hit)
	}
	p := s.target.plan(valid)
	from := s.target.plan(reply{status: 302, location: "http://localhost:18080" + p})
	r := s.fetch(t, "GET", origin+from, "")
	if r.status < 400 || r.header.Get("X-Fetch-Class") != "destination-denied" {
		t.Error("private redirect was not denied")
	}
	s.count(t, from, 1)
	s.count(t, p, 0)
	s.target.mu.Lock()
	defer s.target.mu.Unlock()
	if s.target.denied != 0 {
		t.Error("API asked a proxy to connect to a forbidden destination")
	}
}
func (s *suite) cooldown(t *testing.T) {
	p := s.target.plan(reply{status: 429, after: "1"}, valid)
	r := s.fetch(t, "GET", origin+p, "application/pdf")
	r.expect(t, 200, "verified")
	a := s.trace(t, r, "rate-limited/cooldown", "verified/return")
	hs := s.count(t, p, 2)
	if hs[1].at.Sub(hs[0].at) < time.Second {
		t.Error("retry ignored Retry-After")
	}
	for i, h := range hs {
		s.checkRoute(t, a[i], h)
	}
	// A second call has its own attempt budget but shares the origin cooldown.
	p = s.target.plan(reply{status: 429, after: "120"}, valid)
	next := s.target.plan(valid)
	start := time.Now()
	r = s.fetch(t, "GET", other+p, "")
	r.expect(t, 429, "rate-limited")
	if r.header.Get("Retry-After") != "120" {
		t.Error("missing upstream Retry-After")
	}
	r = s.fetch(t, "GET", other+next, "")
	r.expect(t, 429, "rate-limited")
	if time.Since(start) > 5*time.Second {
		t.Error("long Retry-After did not short circuit")
	}
	s.count(t, p, 1)
	s.count(t, next, 0)
}
