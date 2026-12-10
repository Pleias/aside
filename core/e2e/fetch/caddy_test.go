//go:build e2e

package fetch_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func startCaddy(t *testing.T, binary, backend, dashboard string, logs *os.File) string {
	t.Helper()
	binary, err := filepath.Abs(binary)
	check(t, err)
	source, err := os.ReadFile("../../../Caddyfile")
	check(t, err)
	dir := t.TempDir()
	site := "http://" + unusedAddress(t)
	env := []string{"SITE_ADDRESS=" + site, "HOME=" + dir, "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CACHE_HOME=" + filepath.Join(dir, "cache")}
	if dashboard == "" {
		dashboard = "127.0.0.1:1"
	}
	local := strings.NewReplacer("rota-core:8001", backend, "rota-dashboard:3000", dashboard).Replace(string(source))
	file := filepath.Join(dir, "Caddyfile")
	// Bind only to loopback. Keep the production log filters in the global block.
	start, rest, ok := strings.Cut(local, "\n{\n")
	if !ok {
		t.Fatal("Caddyfile has no global options block")
	}
	local = start + "\n{\n\tdefault_bind 127.0.0.1\n" + rest
	check(t, os.WriteFile(file, []byte(local), 0600))
	adapt := exec.CommandContext(t.Context(), binary, "adapt", "--adapter", "caddyfile", "--config", file)
	adapt.Dir, adapt.Env = dir, env
	adapted, err := adapt.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Fatalf("Caddy configuration: %s", e.Stderr)
		}
		t.Fatal(err)
	}
	// Caddy 2.6 accepts the autosave setting in JSON but not in the Caddyfile.
	var cfg map[string]json.RawMessage
	check(t, json.Unmarshal(adapted, &cfg))
	cfg["admin"] = json.RawMessage(`{"disabled":true,"config":{"persist":false}}`)
	data, err := json.Marshal(cfg)
	check(t, err)
	file = filepath.Join(dir, "caddy.json")
	check(t, os.WriteFile(file, data, 0600))
	cmd := exec.CommandContext(t.Context(), binary, "run", "--config", file)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, logs, logs
	check(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return site
}
