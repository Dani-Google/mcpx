package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// stdoutDuring runs fn with os.Stdout redirected to a pipe and returns what
// fn wrote to it.
func stdoutDuring(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	func() {
		defer func() { os.Stdout = orig }()
		fn()
	}()
	_ = w.Close()
	out := <-done
	_ = r.Close()
	return out
}

// With output: file, every audit entry goes to the file as one JSON object
// per line, and nothing goes to stdout (#177).
func TestLogFileOutputWritesOnlyToFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	var l *Logger
	// New runs inside the capture too: a logger that grabbed os.Stdout when
	// it was built would otherwise go unnoticed.
	out := stdoutDuring(t, func() {
		var err error
		l, err = New(config.AuditConfig{Enabled: true, Output: "file", Path: path})
		if err != nil {
			t.Fatal(err)
		}
		l.Log(Entry{
			Server: "srv", Method: "tools/call", Tool: "read", Client: "alice",
			ClientIP: "203.0.113.7", Allowed: false, Reason: "denied",
			Cache: "miss", DurationMs: 7, StatusCode: 403,
			DLP: map[string]int{"email": 2}, Findings: []string{"MCPX002"},
			Timestamp: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), // ignored: the logger stamps the time
		})
		l.Log(Entry{Server: "s2", Method: "initialize", Allowed: true})
	})
	defer l.Close() // release the file before t.TempDir cleanup (Windows)
	if out != "" {
		t.Fatalf("output: file wrote to stdout: %q", out)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var lines []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("line is not one JSON object: %v: %q", err, sc.Text())
		}
		lines = append(lines, m)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 {
		t.Fatalf("want 2 lines in the audit file, got %d: %v", len(lines), lines)
	}

	full, minimal := lines[0], lines[1]
	want := map[string]any{
		"msg": "mcp.request", "server": "srv", "method": "tools/call",
		"tool": "read", "client": "alice", "client_ip": "203.0.113.7",
		"allowed": false, "reason": "denied", "cache": "miss",
		"duration_ms": float64(7), "status_code": float64(403),
	}
	for k, v := range want {
		if full[k] != v {
			t.Errorf("full entry %q = %v, want %v", k, full[k], v)
		}
	}
	if dlp, _ := full["dlp"].(map[string]any); dlp["email"] != float64(2) {
		t.Errorf("full entry dlp = %v, want email:2", full["dlp"])
	}
	if fs, _ := full["findings"].([]any); len(fs) != 1 || fs[0] != "MCPX002" {
		t.Errorf("full entry findings = %v, want [MCPX002]", full["findings"])
	}
	// The logger stamps each entry itself, so a caller cannot backdate the
	// audit trail with Entry.Timestamp.
	if ts, _ := full["time"].(string); ts == "" {
		t.Error("full entry has no time field")
	} else if at, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		t.Errorf("full entry time %q is not RFC 3339: %v", ts, err)
	} else if d := time.Since(at); d < -time.Minute || d > time.Minute {
		t.Errorf("full entry time = %s, want about now (caller timestamp must not be kept)", ts)
	}

	for _, k := range []string{"time", "server", "method", "allowed"} {
		if _, ok := minimal[k]; !ok {
			t.Errorf("minimal entry is missing %q: %v", k, minimal)
		}
	}
	for _, k := range []string{"tool", "client", "client_ip", "reason", "cache", "duration_ms", "status_code", "dlp", "findings"} {
		if _, ok := minimal[k]; ok {
			t.Errorf("minimal entry has empty field %q: %v", k, minimal)
		}
	}
}
