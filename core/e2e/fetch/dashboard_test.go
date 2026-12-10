//go:build e2e

package fetch_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestDashboardAPIKeys(t *testing.T) {
	if os.Getenv("FETCH_E2E_DASHBOARD") != "1" {
		t.Skip("Set FETCH_E2E_DASHBOARD=1 to run the browser test")
	}
	if os.Getenv("FETCH_E2E_CADDY") == "" {
		t.Fatal("Set FETCH_E2E_CADDY to the Caddy binary")
	}
	for _, name := range []string{"FETCH_E2E_CHROMIUM", "FETCH_E2E_PLAYWRIGHT"} {
		path := os.Getenv(name)
		if !filepath.IsAbs(path) {
			t.Fatalf("Set %s to an absolute path", name)
		}
		_, err := os.Stat(path)
		check(t, err)
	}
	addr := unusedAddress(t)
	s := start(t, addr)
	home := t.TempDir()
	env := []string{"HOME=" + home, "TMPDIR=" + home, "PATH=" + os.Getenv("PATH"), "NEXT_TELEMETRY_DISABLED=1", "NODE_ENV=production"}
	log, err := os.CreateTemp(home, "next-log-")
	check(t, err)
	t.Cleanup(func() { _ = log.Close() })
	_, port, err := net.SplitHostPort(addr)
	check(t, err)
	next := exec.CommandContext(t.Context(), "node", "node_modules/next/dist/bin/next", "start", "--hostname", "127.0.0.1", "--port", port)
	next.Dir, next.Env, next.Stdout, next.Stderr = "../../../dashboard", env, log, log
	check(t, next.Start())
	t.Cleanup(func() { _ = next.Process.Kill(); _ = next.Wait() })
	deadline := time.Now().Add(20 * time.Second)
	for {
		r, err := s.client.Get(s.base + "/login")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("The built dashboard did not serve /login through Caddy")
		}
		time.Sleep(100 * time.Millisecond)
	}
	var paths, targets [4]string
	for i := range paths {
		paths[i] = s.target.plan(valid)
		targets[i] = trustedOrigin + paths[i]
	}
	input, err := json.Marshal(struct {
		Base, User, Password, PDF string
		Targets                   [4]string
	}{s.base, s.adminUser, s.adminPassword, pdf, targets})
	check(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "dashboard-browser.cjs")
	cmd.Env = append(env,
		"FETCH_E2E_PLAYWRIGHT="+os.Getenv("FETCH_E2E_PLAYWRIGHT"),
		"FETCH_E2E_CHROMIUM="+os.Getenv("FETCH_E2E_CHROMIUM"),
		"LD_LIBRARY_PATH="+os.Getenv("LD_LIBRARY_PATH"),
	)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		var failure struct{ Step string }
		if json.Unmarshal(out, &failure) == nil && failure.Step != "" {
			t.Fatalf("Browser test failed: %s", failure.Step)
		}
		t.Fatal(err)
	}
	var keys []string
	check(t, json.Unmarshal(out, &keys))
	if len(keys) != 2 || keys[0] == "" || keys[1] == "" || keys[0] == keys[1] {
		t.Fatal("Expected two distinct keys")
	}
	logs, err := os.ReadFile(s.logs)
	check(t, err)
	nextLogs, err := os.ReadFile(log.Name())
	check(t, err)
	logs = append(logs, nextLogs...)
	for _, key := range keys {
		if bytes.Contains(logs, []byte(key)) {
			t.Fatal("A service logged an API key")
		}
	}
	for i, n := range []int{1, 1, 0, 1} {
		for _, h := range s.count(t, paths[i], n) {
			if h.header.Get("Authorization") != "" {
				t.Fatal("Authorization reached the target")
			}
			headers, err := json.Marshal(h.header)
			check(t, err)
			for _, key := range keys {
				if bytes.Contains(headers, []byte(key)) {
					t.Fatal("An API key reached the target")
				}
			}
		}
	}
}
