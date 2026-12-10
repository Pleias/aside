//go:build e2e

package fetch_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const keysPath = "/api/v1/api-keys"
const corsOrigin = "https://client.example"

var targetAuth = rand.Text()
var targetKey = rand.Text()
var retiredToken = rand.Text()

type keyMetadata struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}
type issuedKey struct {
	Key    keyMetadata `json:"key"`
	Secret string      `json:"secret"`
}

func (s *suite) apiRequest(t *testing.T, method, path, body string, headers http.Header) result {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, s.base+path, strings.NewReader(body))
	check(t, err)
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	check(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(t, err)
	return result{resp.StatusCode, resp.Header, string(b)}
}
func (r result) wantStatus(t *testing.T, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("got HTTP %d, want %d", r.status, status)
	}
}
func (r result) wantKeyResponse(t *testing.T, status int) {
	t.Helper()
	r.wantStatus(t, status)
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatal("key response lacks Cache-Control: no-store")
	}
}
func (s *suite) listKeys(t *testing.T) []keyMetadata {
	t.Helper()
	r := s.apiRequest(t, "GET", keysPath, "", bearer("Authorization", s.adminJWT))
	r.wantKeyResponse(t, 200)
	var list struct {
		Keys []keyMetadata `json:"keys"`
	}
	d := json.NewDecoder(strings.NewReader(r.body))
	d.DisallowUnknownFields()
	if d.Decode(&list) != nil || list.Keys == nil {
		t.Fatal("expected an array of key metadata")
	}
	return list.Keys
}
func bearer(header, token string) http.Header { return http.Header{header: {"Bearer " + token}} }
func (s *suite) loginAndCreateKey(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(map[string]string{"username": s.adminUser, "password": s.adminPassword})
	check(t, err)
	r := s.apiRequest(t, "POST", "/api/v1/auth/login", string(data), nil)
	r.wantStatus(t, 200)
	var login struct{ Token string }
	check(t, json.Unmarshal([]byte(r.body), &login))
	if login.Token == "" {
		t.Fatal("login returned no JWT")
	}
	s.adminJWT = login.Token
	if len(s.listKeys(t)) != 0 {
		t.Fatal("new database already contains keys")
	}
	k := s.createKey(t, "primary")
	s.keyID, s.token = k.Key.ID, k.Secret
}
func (s *suite) createKey(t *testing.T, name string) issuedKey {
	t.Helper()
	data, err := json.Marshal(map[string]string{"name": name})
	check(t, err)
	r := s.apiRequest(t, "POST", keysPath, string(data), bearer("Authorization", s.adminJWT))
	r.wantKeyResponse(t, 201)
	var key issuedKey
	check(t, json.Unmarshal([]byte(r.body), &key))
	prefix := "rota_fetch_" + key.Key.ID + "."
	suffix, ok := strings.CutPrefix(key.Secret, prefix)
	if !ok || len(suffix) != base64.RawURLEncoding.EncodedLen(sha256.Size) || key.Key.ID == "" || key.Key.Name != strings.TrimSpace(name) || key.Key.CreatedAt.IsZero() || key.Key.RevokedAt != nil {
		t.Fatal("invalid key creation response")
	}
	s.secrets = append(s.secrets, key.Secret, suffix)
	return key
}

func (s *suite) rejected(t *testing.T, base string, h http.Header, status int, class string) {
	t.Helper()
	p := s.target.plan(valid)
	before := s.target.connects.Load()
	r, err := s.call("GET", "z="+url.QueryEscape(base+p), "", h)
	check(t, err)
	r.expect(t, status, class)
	s.count(t, p, 0)
	if before != s.target.connects.Load() {
		t.Fatal("rejected request reached a proxy")
	}
	s.trace(t, r)
}
func (s *suite) apiKeys(t *testing.T) {
	admin := bearer("Authorization", s.adminJWT)
	second := s.createKey(t, "  rotation  ")
	if s.token == second.Secret || s.keyID == second.Key.ID {
		t.Fatal("rotation did not issue a distinct key")
	}
	usable := func(token string) {
		t.Helper()
		p := s.target.plan(valid)
		r, err := s.call("GET", "z="+url.QueryEscape(trustedOrigin+p), "", bearer("Z-Authorization", token))
		check(t, err)
		r.expect(t, 200, "complete")
		s.count(t, p, 1)
	}
	usable(s.token)
	usable(second.Secret)
	for _, idToken := range []struct{ id, token string }{{s.keyID, s.token}, {second.Key.ID, second.Secret}} {
		_, suffix, _ := strings.Cut(idToken.token, ".")
		raw, err := base64.RawURLEncoding.DecodeString(suffix)
		check(t, err)
		digest := sha256.Sum256(raw)
		var row string
		var stored []byte
		check(t, s.db.Pool.QueryRow(t.Context(), "SELECT to_jsonb(k)::text, secret_hash FROM api_keys k WHERE id=$1", idToken.id).Scan(&row, &stored))
		if !bytes.Equal(stored, digest[:]) || strings.Contains(row, suffix) || strings.Contains(row, hex.EncodeToString(raw)) {
			t.Fatal("database did not store only the key digest")
		}
	}
	list := func(revoked bool) {
		t.Helper()
		keys := s.listKeys(t)
		if len(keys) != 2 {
			t.Fatal("expected two key records")
		}
		for _, pair := range []struct {
			id, name string
			revoked  bool
		}{{s.keyID, "primary", false}, {second.Key.ID, "rotation", revoked}} {
			if !slices.ContainsFunc(keys, func(k keyMetadata) bool {
				return k.ID == pair.id && k.Name == pair.name && !k.CreatedAt.IsZero() && (k.RevokedAt != nil) == pair.revoked
			}) {
				t.Fatal("incorrect key metadata")
			}
		}
	}
	list(false)
	t.Run("management validation", func(t *testing.T) {
		before := s.listKeys(t)
		for _, c := range []struct {
			name, method, path, body string
			status                   int
		}{
			{"blank name", "POST", keysPath, `{"name":"  "}`, 400},
			{"long name", "POST", keysPath, `{"name":"` + strings.Repeat("a", 101) + `"}`, 400},
			{"unknown field", "POST", keysPath, `{"name":"fixture","extra":"value"}`, 400},
			{"trailing JSON", "POST", keysPath, `{"name":"fixture"} {}`, 400},
			{"oversized name", "POST", keysPath, `{"name":"` + strings.Repeat("a", 4096) + `"}`, 413},
			{"bad revoke ID", "DELETE", keysPath + "/not-a-uuid", "", 400},
			{"unknown revoke ID", "DELETE", keysPath + "/" + uuid.NewString(), "", 404},
		} {
			t.Run(c.name, func(t *testing.T) {
				s.apiRequest(t, c.method, c.path, c.body, admin).wantKeyResponse(t, c.status)
				if !slices.Equal(before, s.listKeys(t)) {
					t.Fatal("rejected request changed the key list")
				}
			})
		}
	})
	for _, header := range []string{"Authorization", "Z-Authorization"} {
		h := bearer(header, s.token)
		for _, req := range []struct{ method, path, body string }{
			{"GET", "/api/v1/auth/me", ""},
			{"POST", keysPath, `{"name":"unauthorized"}`},
			{"GET", keysPath, ""},
			{"DELETE", keysPath + "/" + second.Key.ID, ""},
		} {
			s.apiRequest(t, req.method, req.path, req.body, h).wantStatus(t, 401)
		}
	}
	for range 2 {
		s.apiRequest(t, "DELETE", keysPath+"/"+second.Key.ID, "", admin).wantKeyResponse(t, 204)
	}
	list(true)
	usable(s.token)
	_, suffix, _ := strings.Cut(second.Secret, ".")
	unknown := "rota_fetch_" + uuid.NewString() + "." + suffix
	for _, c := range []struct {
		name    string
		headers http.Header
	}{
		{"missing", nil},
		{"malformed key", bearer("Z-Authorization", "rota_fetch_bad")},
		{"malformed scheme", http.Header{"Z-Authorization": {"Basic fixture"}}},
		{"unknown", bearer("Z-Authorization", unknown)},
		{"wrong secret", bearer("Z-Authorization", "rota_fetch_"+s.keyID+"."+suffix)},
		{"revoked", bearer("Z-Authorization", second.Secret)},
		{"duplicate", http.Header{"Z-Authorization": {"Bearer " + s.token, "Bearer " + s.token}}},
		{"JWT", bearer("Z-Authorization", s.adminJWT)},
		{"organization key in Authorization", bearer("Authorization", s.token)},
		{"retired shared token in Authorization", bearer("Authorization", retiredToken)},
		{"retired shared token in Z-Authorization", bearer("Z-Authorization", retiredToken)},
	} {
		t.Run(c.name, func(t *testing.T) { s.rejected(t, trustedOrigin, c.headers, 401, "unauthorized") })
	}
	t.Run("database unavailable", func(t *testing.T) {
		_, err := s.db.Pool.Exec(t.Context(), "ALTER TABLE api_keys RENAME TO unavailable_api_keys")
		check(t, err)
		defer func() {
			_, err := s.db.Pool.Exec(t.Context(), "ALTER TABLE unavailable_api_keys RENAME TO api_keys")
			check(t, err)
		}()
		s.rejected(t, trustedOrigin, s.headers(""), 503, "auth-unavailable")
	})
}

func (s *suite) targetCredentials(t *testing.T) {
	for _, name := range []string{"Authorization", "X-API-Key"} {
		h := s.headers("")
		value := targetKey
		if name == "Authorization" {
			value = "Bearer " + targetAuth
		}
		h.Set(name, value)
		s.rejected(t, origin, h, 400, "insecure-target-credentials")
		for _, serviceCredential := range []string{s.token, s.adminJWT} {
			value := serviceCredential
			if name == "Authorization" {
				value = "Bearer " + value
			}
			h.Set(name, value)
			s.rejected(t, trustedOrigin, h, 400, "invalid-target-credentials")
		}
	}
	t.Run("target JWT", func(t *testing.T) {
		now := time.Now()
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"username": s.adminUser, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}).SignedString([]byte(rand.Text()))
		check(t, err)
		h := s.headers("")
		h.Set("Authorization", "Bearer "+token)
		p := s.target.plan(valid)
		r, err := s.call("GET", "z="+url.QueryEscape(trustedOrigin+p), "", h)
		check(t, err)
		r.expect(t, 200, "complete")
		if !slices.Equal(s.count(t, p, 1)[0].header.Values("Authorization"), []string{"Bearer " + token}) {
			t.Fatal("HTTPS target did not receive its JWT unchanged")
		}
	})
	for _, method := range []string{"GET", "HEAD"} {
		p := s.target.plan(valid)
		from := s.target.plan(reply{status: 307, location: trustedOrigin + p})
		h := s.headers("")
		h.Set("Authorization", "Bearer "+targetAuth)
		h.Set("X-API-Key", targetKey)
		r, err := s.call(method, "z="+url.QueryEscape(trustedOrigin+from), "", h)
		check(t, err)
		r.expect(t, 200, "complete")
		for _, path := range []string{from, p} {
			v := s.count(t, path, 1)[0]
			if v.method != method || v.header.Get("Authorization") != "Bearer "+targetAuth || v.header.Get("X-API-Key") != targetKey {
				t.Fatal("same-origin redirect changed method or credentials")
			}
		}
	}
}
func (s *suite) keyCORS(t *testing.T) {
	names := []string{"authorization", "z-authorization", "x-api-key"}
	h := http.Header{"Origin": {corsOrigin}, "Access-Control-Request-Method": {"GET"}, "Access-Control-Request-Headers": {strings.Join(names, ", ")}}
	for _, path := range []string{"/api/v0/fetch", keysPath} {
		r := s.apiRequest(t, "OPTIONS", path, "", h)
		allowed := strings.Split(strings.ToLower(strings.Join(r.header.Values("Access-Control-Allow-Headers"), ",")), ",")
		for i := range allowed {
			allowed[i] = strings.TrimSpace(allowed[i])
		}
		if path == keysPath {
			if slices.Contains(allowed, "z-authorization") || slices.Contains(allowed, "x-api-key") || slices.Contains(allowed, "*") {
				t.Fatal("dashboard preflight permits fetch headers")
			}
			continue
		}
		if r.status/100 != 2 || r.header.Get("Access-Control-Allow-Origin") != corsOrigin {
			t.Fatal("fetch preflight did not permit the fixture origin")
		}
		for _, n := range names {
			if !slices.Contains(allowed, n) {
				t.Errorf("fetch preflight does not permit %s", n)
			}
		}
	}
}
