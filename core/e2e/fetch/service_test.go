//go:build e2e

package fetch_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alpkeskin/rota/core/internal/api"
	"github.com/alpkeskin/rota/core/internal/config"
	"github.com/alpkeskin/rota/core/internal/database"
	"github.com/alpkeskin/rota/core/pkg/logger"
	"github.com/jackc/pgx/v5"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func unusedAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	addr := l.Addr().String()
	check(t, l.Close())
	return addr
}

// Only the generated database name can reach a migration or a DROP statement.
func isolatedDB(t *testing.T, log *logger.Logger) *database.DB {
	raw := os.Getenv("FETCH_E2E_DSN")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || !net.ParseIP(u.Hostname()).IsLoopback() || u.User == nil || len(u.Path) < 2 || u.Fragment != "" {
		t.Fatal("Set FETCH_E2E_DSN to an explicit PostgreSQL URL with a literal loopback address, user, and database")
	}
	if u.RawQuery != "" && u.RawQuery != "sslmode=disable" {
		t.Fatal("Only sslmode=disable is supported")
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "PG") {
			t.Setenv(key, "")
		}
	}
	u.RawQuery = "sslmode=disable"
	cfg, err := pgx.ParseConfig(u.String())
	check(t, err)
	ctx := t.Context()
	admin, err := pgx.ConnectConfig(ctx, cfg)
	check(t, err)
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	name := "rota_fetch_e2e_" + strings.ToLower(rand.Text())
	ident := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+ident+" TEMPLATE template0")
	check(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
		if err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
	})
	quote := func(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
	db, err := database.New(ctx, &config.DatabaseConfig{Host: cfg.Host, Port: int(cfg.Port), User: quote(cfg.User), Password: quote(cfg.Password), Name: name, SSLMode: "disable"}, nil, log)
	check(t, err)
	t.Cleanup(db.Close)
	var current string
	check(t, db.Pool.QueryRow(ctx, "SELECT current_database()").Scan(&current))
	if current != name {
		t.Fatal("database isolation check failed")
	}
	check(t, db.Migrate(ctx))
	var version string
	check(t, db.Pool.QueryRow(ctx, "SELECT extversion FROM pg_extension WHERE extname='timescaledb'").Scan(&version))
	t.Log("TimescaleDB", version)
	return db
}

type suite struct {
	base, token, logs                         string
	adminUser, adminPassword, adminJWT, keyID string
	secrets                                   []string
	client                                    *http.Client
	db                                        *database.DB
	target                                    *fixture
	stopAPI                                   func()
	dead                                      int
	live                                      [2]int
}

func start(t *testing.T, dashboardAddr string) *suite {
	t.Helper()
	// The hostname passes the origin check. Its loopback address must still fail before CONNECT.
	t.Setenv("FETCH_ALLOWED_ORIGINS", origin+","+other+","+secure+","+trustedOrigin+","+trustedOther+",http://localhost:18080")
	return startConfigured(t, dashboardAddr)
}

func startConfigured(t *testing.T, dashboardAddr string) *suite {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout-")
	check(t, err)
	t.Cleanup(func() { _ = f.Close() })
	old := os.Stdout
	os.Stdout = f
	t.Cleanup(func() { os.Stdout = old })
	log := logger.New("debug")
	s := &suite{logs: f.Name(), adminUser: "fixture-admin", adminPassword: rand.Text(), client: &http.Client{Transport: &http.Transport{}, Timeout: 35 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, target: newFixture()}
	t.Cleanup(func() {
		b, err := os.ReadFile(s.logs)
		check(t, err)
		for _, secret := range append([]string{s.adminPassword, s.adminJWT, proxyPass, proxyBasic, privateBody, privateQuery, targetAuth, targetKey}, s.secrets...) {
			if secret != "" && strings.Contains(string(b), secret) {
				t.Error("stdout contains a request secret")
			}
		}
	})
	trustFixtureRoot(t)
	s.db = isolatedDB(t, log)
	ctx := t.Context()
	var pool int
	check(t, s.db.Pool.QueryRow(ctx, `INSERT INTO proxy_pools(name,description,health_check_enabled,auto_sync,sync_mode) VALUES ('fetch fixture','Local test only',false,false,'manual') RETURNING id`).Scan(&pool))
	add := func(p proxyConfig) int {
		var id int
		check(t, s.db.Pool.QueryRow(ctx, `INSERT INTO proxies(address,protocol,username,password,status) VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),'active') RETURNING id`, p.addr, p.scheme, p.user, p.password).Scan(&id))
		_, err := s.db.Pool.Exec(ctx, `INSERT INTO pool_proxies(pool_id,proxy_id) VALUES ($1,$2)`, pool, id)
		check(t, err)
		return id
	}
	s.dead = add(proxyConfig{addr: unusedAddress(t), scheme: "http"})
	for i := range s.live {
		s.live[i] = add(startProxy(t, s.target, i))
	}
	t.Setenv("ROTA_ADMIN_USER", s.adminUser)
	t.Setenv("ROTA_ADMIN_PASSWORD", s.adminPassword)
	t.Setenv("CORS_ALLOWED_ORIGINS", corsOrigin)
	// The retired setting must not authorize requests, even if an operator leaves it in the environment.
	t.Setenv("FETCH_TOKEN", retiredToken)
	s.secrets = append(s.secrets, retiredToken)
	t.Setenv("FETCH_POOL_ID", strconv.Itoa(pool))
	cfg, err := config.Load()
	check(t, err)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	s.base = "http://" + listener.Addr().String()
	server := api.New(cfg, log, s.db)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	s.stopAPI = func() {
		s.client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		check(t, server.Shutdown(ctx))
	}
	t.Cleanup(s.stopAPI)
	if binary := os.Getenv("FETCH_E2E_CADDY"); binary != "" {
		s.base = startCaddy(t, binary, listener.Addr().String(), dashboardAddr, f)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("API stopped: %v", err)
		default:
		}
		r, err := s.client.Get(s.base + "/health")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				s.loginAndCreateKey(t)
				return s
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("API did not start")
	return nil
}

type attempt struct {
	Msg           string
	RequestID     string          `json:"request_id"`
	ProxyID       json.RawMessage `json:"proxy_id"`
	Attempt       int
	Class, Action string
	Duration      *float64 `json:"duration_ms"`
}

func (s *suite) attempts(t *testing.T, id string) []attempt {
	t.Helper()
	if id == "" {
		t.Fatal("missing X-Request-ID")
	}
	b, err := os.ReadFile(s.logs)
	check(t, err)
	var rows []attempt
	for _, line := range strings.Split(string(b), "\n") {
		var a attempt
		if json.Unmarshal([]byte(line), &a) == nil && a.Msg == "fetch attempt" && a.RequestID == id {
			if a.Duration == nil || *a.Duration < 0 || len(a.ProxyID) == 0 {
				t.Error("missing attempt fields")
			}
			rows = append(rows, a)
		}
	}
	return rows
}
func (s *suite) trace(t *testing.T, r result, steps ...string) []attempt {
	t.Helper()
	rows := s.attempts(t, r.header.Get("X-Request-ID"))
	if len(rows) != len(steps) {
		t.Fatalf("got %d attempts, want %d: %+v", len(rows), len(steps), rows)
	}
	for i, a := range rows {
		if a.Attempt != i+1 || a.Class+"/"+a.Action != steps[i] {
			t.Errorf("attempt %d: got %s/%s (number %d), want %s", i+1, a.Class, a.Action, a.Attempt, steps[i])
		}
	}
	return rows
}
func proxyID(a attempt) string { return strings.Trim(string(a.ProxyID), `"`) }
func (s *suite) checkRoute(t *testing.T, a attempt, h hit) {
	t.Helper()
	if proxyID(a) != fmt.Sprint(s.live[h.proxy]) {
		t.Errorf("log proxy %s differs from actual proxy %d", a.ProxyID, s.live[h.proxy])
	}
}
