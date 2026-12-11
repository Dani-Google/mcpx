package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func auditFileYAML(path string) string {
	return fmt.Sprintf("audit:\n  enabled: true\n  output: file\n  path: %q\n", path)
}

// A reload whose audit log can't be opened is a failed reload: the running
// config and its audit log stay in use, so calls don't go unaudited (#246).
func TestReloadKeepsOldConfigWhenAuditLogCannotBeOpened(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "missing", "audit.log")
	isDir := t.TempDir()
	for _, tc := range []struct{ name, audit, wantErr string }{
		{"missing directory", auditFileYAML(missingDir), missingDir},
		{"path is a directory", auditFileYAML(isDir), isDir},
		{"no path", "audit:\n  enabled: true\n  output: file\n", "requires a path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "mcpx.yaml")
			auditPath := filepath.Join(dir, "audit.log")
			rl := startStdioGateway(t, path, stdioHeader+auditFileYAML(auditPath)+
				"servers:\n"+stdioServerYAML(t, "kept", "1", ""))
			pid := childPid(t, rl.handler, "kept")

			// Were it applied, this config would restart the child and
			// add a server.
			writeConfig(t, path, stdioHeader+tc.audit+"servers:\n"+
				stdioServerYAML(t, "kept", "1", "    args: [\"-x\"]\n")+stdioServerYAML(t, "added", "1", ""))
			logs := captureLogs(t)
			err := rl.loadAndApply(path)
			if err == nil || !strings.Contains(err.Error(), "audit: ") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("reload error = %v, want an audit error with %q", err, tc.wantErr)
			}
			for _, s := range []string{"config reloaded", "continuing without audit"} {
				if strings.Contains(logs.String(), s) {
					t.Errorf("failed reload logged %q:\n%s", s, logs)
				}
			}

			before := readFile(t, auditPath)
			if got := childPid(t, rl.handler, "kept"); got != pid {
				t.Errorf("kept: pid %d after the failed reload, want %d", got, pid)
			}
			if code, _ := toolCall(rl.handler, "added", "pid", nil); code != http.StatusNotFound {
				t.Errorf("added: status %d, want 404 from the old config", code)
			}
			if after := readFile(t, auditPath); len(after) <= len(before) {
				t.Error("calls after the failed reload are missing from the audit log")
			}

			// Once the audit settings are right the same edit applies.
			newAuditPath := filepath.Join(dir, "audit-new.log")
			writeConfig(t, path, stdioHeader+auditFileYAML(newAuditPath)+"servers:\n"+stdioServerYAML(t, "added", "1", ""))
			if err := rl.loadAndApply(path); err != nil {
				t.Fatalf("good reload after a failed one: %v", err)
			}
			childPid(t, rl.handler, "added")
			if len(readFile(t, newAuditPath)) == 0 {
				t.Error("calls after the good reload are missing from the new audit log")
			}
			if holdsOpen(auditPath) {
				t.Error("the good reload left the old audit log open")
			}
		})
	}
}

// At startup there is no earlier audit log to keep: mcpx logs the error and
// serves without one.
func TestStartupServesWhenAuditLogCannotBeOpened(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	logs := captureLogs(t)
	rl := startStdioGateway(t, path, stdioHeader+
		auditFileYAML(filepath.Join(dir, "missing", "audit.log"))+
		"servers:\n"+stdioServerYAML(t, "up", "1", ""))
	if !strings.Contains(logs.String(), "continuing without audit") {
		t.Errorf("startup did not log the audit error:\n%s", logs)
	}
	childPid(t, rl.handler, "up")
}

// When the gateway can't be built at startup, requests refused before the
// gateway are still audited, and a good reload closes that log.
func TestStartupAuditsWhenGatewayBuildFails(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	cfg := unbuildableConfig(t, filepath.Join(dir, "mcpx.yaml"), stdioHeader+auditFileYAML(auditPath)+"servers:\n")
	rl := newTestReloader(t, cfg)
	if got := mcpStatus(rl.handler, nil); got != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", got)
	}
	if got := hostStatus(rl.handler, "evil.example"); got != http.StatusForbidden {
		t.Fatalf("foreign Host: status %d, want 403", got)
	}
	if got := readFile(t, auditPath); !strings.Contains(got, "host_not_allowed") {
		t.Errorf("audit log = %q, want the refused request", got)
	}

	// A good reload retires that log: nothing may still hold it open.
	path := filepath.Join(dir, "good.yaml")
	writeConfig(t, path, stdioHeader)
	good, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.apply(good); err != nil {
		t.Fatal(err)
	}
	if holdsOpen(auditPath) {
		t.Error("the startup audit log is still open after a good reload")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
