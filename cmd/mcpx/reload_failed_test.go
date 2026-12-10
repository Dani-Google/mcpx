package main

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// unbuildableConfig loads a valid config whose last server pins a CA file,
// then deletes that file: the config loads, the gateway can't be built. This
// is the race of issue #205 without the timing.
func unbuildableConfig(t *testing.T, path, body string) *config.Config {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, path, body+fmt.Sprintf("  - name: pinned\n    transport: http\n    url: https://127.0.0.1:1\n    tls:\n      ca_file: %q\n", ca))
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ca); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// holdsOpen reports whether this process has path open. It only knows on
// Linux; elsewhere it reports false.
func holdsOpen(path string) bool {
	fds, _ := filepath.Glob("/proc/self/fd/*")
	for _, fd := range fds {
		if target, err := os.Readlink(fd); err == nil && target == path {
			return true
		}
	}
	return false
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// A reload whose gateway can't be built is a failed reload: it returns an
// error, does not log "config reloaded", and leaves the running config and
// its stdio children as they were (#205).
func TestReloadKeepsOldConfigWhenGatewayBuildFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	auditPath := filepath.Join(dir, "audit.log")
	rl := startStdioGateway(t, path, stdioHeader+
		fmt.Sprintf("audit:\n  enabled: true\n  output: file\n  path: %q\n", auditPath)+
		"servers:\n"+stdioServerYAML(t, "changed", "1", "")+stdioServerYAML(t, "dropped", "1", ""))
	rl.cs = cache.New(cache.Config{}, true)
	rl.cs.Put("k", []byte("{}"), "application/json", time.Hour)
	changed, dropped := childPid(t, rl.handler, "changed"), childPid(t, rl.handler, "dropped")

	// Were it applied, this config would restart one child, stop the other,
	// add a third server, write another audit log and empty the cache.
	newAuditPath := filepath.Join(dir, "audit-new.log")
	bad := unbuildableConfig(t, path, stdioHeader+
		fmt.Sprintf("audit:\n  enabled: true\n  output: file\n  path: %q\n", newAuditPath)+"cache:\n  enabled: true\n  purge_on_reload: true\nservers:\n"+
		stdioServerYAML(t, "changed", "1", "    args: [\"-x\"]\n")+stdioServerYAML(t, "added", "1", ""))
	logs := captureLogs(t)
	err := rl.apply(bad)
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("apply error = %v, want one that names the server", err)
	}
	for _, s := range []string{"config reloaded", "serving 503"} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("failed reload logged %q:\n%s", s, logs)
		}
	}

	if _, err := os.Stat(newAuditPath); err != nil {
		t.Fatalf("the failed reload never opened its audit log: %v", err)
	}
	if holdsOpen(newAuditPath) {
		t.Error("the failed reload left its audit log open")
	}

	before, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := childPid(t, rl.handler, "changed"); got != changed {
		t.Errorf("changed: pid %d after the failed reload, want %d", got, changed)
	}
	if got := childPid(t, rl.handler, "dropped"); got != dropped {
		t.Errorf("dropped: pid %d after the failed reload, want %d", got, dropped)
	}
	if code, _ := toolCall(rl.handler, "added", "pid", nil); code != http.StatusNotFound {
		t.Errorf("added: status %d, want 404 from the old config", code)
	}
	after, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) <= len(before) {
		t.Error("calls after the failed reload are missing from the audit log")
	}
	if rl.cs.Get("k") == nil {
		t.Error("the failed reload emptied the cache")
	}
	for name, s := range healthByName(t, rl.handler) {
		if !s.Healthy {
			t.Errorf("/health: %s is unhealthy (%s) after the failed reload", name, s.Error)
		}
	}
}

// A failed reload to a config without auth must not open the gateway, and
// must not use up the warning of the good reload that does it later. That
// reload started loading first, as when SIGHUP and -watch race: a load that
// failed to apply must not make it stale.
func TestFailedReloadKeepsAuthOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: 127.0.0.1:8080\nauth:\n  enabled: true\n  type: bearer\n  token: reload-secret-token\n")
	initial, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, initial)

	writeConfig(t, path, stdioHeader)
	good, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := unbuildableConfig(t, path, stdioHeader+"servers:\n")
	logs := captureLogs(t)
	if err := rl.apply(bad); err == nil {
		t.Fatal("a config whose gateway can't be built was applied")
	}
	if got := mcpStatus(rl.handler, nil); got != http.StatusUnauthorized {
		t.Fatalf("after the failed reload: status %d without a token, want 401", got)
	}
	const turnedOff = "config reload turned auth off"
	if strings.Contains(logs.String(), turnedOff) {
		t.Errorf("failed reload logged %q, but auth is still on", turnedOff)
	}

	if err := rl.apply(good); err != nil {
		t.Fatalf("good reload after a failed one: %v", err)
	}
	if got := mcpStatus(rl.handler, nil); got == http.StatusUnauthorized {
		t.Error("the good reload was not applied")
	}
	if !strings.Contains(logs.String(), turnedOff) {
		t.Errorf("the good reload did not log %q:\n%s", turnedOff, logs)
	}
}
