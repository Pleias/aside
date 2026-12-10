//go:build e2e

package fetch_test

import (
	"net/url"
	"os"
	"testing"
)

func TestFetchWildcardOrigins(t *testing.T) {
	t.Setenv("FETCH_ALLOWED_ORIGINS", " \t* ")
	s := startConfigured(t, "")
	_, err := s.db.Pool.Exec(t.Context(), "UPDATE proxies SET status='failed' WHERE id=$1", s.dead)
	check(t, err)
	s.rejected(t, secondOrigin, nil, 401, "unauthorized")
	s.rejected(t, secondOrigin, bearer("Z-Authorization", s.adminJWT), 401, "unauthorized")

	for _, base := range []string{origin, secondOrigin} {
		p := s.target.plan(valid)
		r := s.fetch(t, "GET", base+p, "application/pdf")
		r.expect(t, 200, "verified")
		h := s.count(t, p, 1)[0]
		u, err := url.Parse(base)
		check(t, err)
		if h.host != u.Host || r.body != pdf {
			t.Fatal("unexpected target host or response body")
		}
		s.checkRoute(t, s.trace(t, r, "verified/return")[0], h)
	}

	t.Run("cross-origin redirect", func(t *testing.T) {
		p := s.target.plan(valid)
		from := s.target.plan(reply{status: 302, location: secondOrigin + p})
		headers := s.headers("application/pdf")
		headers.Set("Authorization", "Bearer "+targetAuth)
		headers.Set("X-API-Key", targetKey)
		headers.Set("Cookie", "session=caller")
		r, err := s.call("GET", "z="+url.QueryEscape(trustedOrigin+from), "", headers)
		check(t, err)
		r.expect(t, 200, "verified")
		first := s.count(t, from, 1)[0]
		last := s.count(t, p, 1)[0]
		if first.host != ip+":18444" || last.host != secondAuthority {
			t.Fatal("redirect used the wrong host")
		}
		if first.header.Get("Authorization") != "Bearer "+targetAuth || first.header.Get("X-API-Key") != targetKey {
			t.Fatal("first target did not receive target credentials")
		}
		for _, name := range []string{"Authorization", "X-API-Key", "Cookie"} {
			if len(last.header.Values(name)) != 0 {
				t.Errorf("redirect sent %s to the second origin", name)
			}
		}
		rows := s.trace(t, r, "redirect/redirect", "verified/return")
		s.checkRoute(t, rows[0], first)
		s.checkRoute(t, rows[1], last)
	})
	for _, dst := range []string{"http://10.1.2.3", "http://127.0.0.1", "http://localhost", "http://169.254.169.254", "ftp://" + ip} {
		t.Run(dst, func(t *testing.T) {
			p := s.target.plan(valid)
			before := s.target.connects.Load()
			r := s.fetch(t, "GET", dst+p, "")
			r.expect(t, 403, "destination-denied")
			s.count(t, p, 0)
			if s.target.connects.Load() != before {
				t.Fatal("a proxy received a request for the denied target")
			}

			from := s.target.plan(reply{status: 302, location: dst + p})
			r = s.fetch(t, "GET", origin+from, "")
			r.expect(t, 403, "destination-denied")
			s.count(t, from, 1)
			s.count(t, p, 0)
			if got := s.target.connects.Load() - before; got != 1 {
				t.Errorf("proxies received %d requests, want only the initial CONNECT", got)
			}
		})
	}
}

func TestFetchDisabledOriginPolicies(t *testing.T) {
	const key = "FETCH_ALLOWED_ORIGINS"
	for _, tc := range []struct{ name, value string }{
		{"missing", ""},
		{"blank", " \t "},
		{"malformed", origin + "," + secondOrigin + "/not-an-origin"},
		{"mixed first", "*," + origin},
		{"mixed last", origin + ",*"},
		{"duplicate wildcard", "*,*"},
		{"empty entry", "*,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			if tc.name == "missing" {
				check(t, os.Unsetenv(key))
			}
			s := startConfigured(t, "")
			s.rejected(t, origin, s.headers(""), 503, "fetch-disabled")
		})
	}
}
