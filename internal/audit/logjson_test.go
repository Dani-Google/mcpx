package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// was written. LogJSON prints to the process stdout.
func captureStdout(t *testing.T, fn func()) string {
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

func TestLogJSONDisabledWritesNothing(t *testing.T) {
	l, err := New(config.AuditConfig{Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		l.LogJSON(Entry{Server: "s", Method: "tools/call", Allowed: true})
	})
	if out != "" {
		t.Fatalf("disabled logger wrote %q", out)
	}
}

func TestLogJSONEnabledWritesOneJSONLine(t *testing.T) {
	l, err := New(config.AuditConfig{Enabled: true, Output: "stdout"})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().UTC().Add(-time.Second)
	out := captureStdout(t, func() {
		l.LogJSON(Entry{
			Server: "srv", Method: "tools/call", Tool: "read", Client: "alice",
			ClientIP: "203.0.113.7", Allowed: false, Reason: "denied",
			Cache: "miss", DurationMs: 7, StatusCode: 403,
			DLP: map[string]int{"email": 2}, Findings: []string{"MCPX002"},
		})
	})
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("want exactly one newline-terminated line, got %q", out)
	}
	var got Entry
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("output is not JSON: %v: %q", err, out)
	}
	if got.Server != "srv" || got.Method != "tools/call" || got.Tool != "read" ||
		got.Client != "alice" || got.ClientIP != "203.0.113.7" || got.Allowed ||
		got.Reason != "denied" || got.Cache != "miss" || got.DurationMs != 7 ||
		got.StatusCode != 403 || got.DLP["email"] != 2 ||
		len(got.Findings) != 1 || got.Findings[0] != "MCPX002" {
		t.Fatalf("fields not preserved: %+v", got)
	}
	if got.Timestamp.Before(before) || got.Timestamp.After(time.Now().Add(time.Second)) {
		t.Fatalf("timestamp not set to now: %v", got.Timestamp)
	}
	var raw struct {
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(raw.Timestamp, "Z") {
		t.Fatalf("timestamp not UTC (no Z suffix): %q", raw.Timestamp)
	}
}

// The logger stamps the entry itself, so a caller cannot backdate the audit
// trail.
func TestLogJSONOverridesCallerTimestamp(t *testing.T) {
	l := &Logger{enabled: true}
	out := captureStdout(t, func() {
		l.LogJSON(Entry{Server: "s", Method: "m", Timestamp: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)})
	})
	var got Entry
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Timestamp.Year() < 2024 {
		t.Fatalf("caller timestamp kept: %v", got.Timestamp)
	}
}

func TestLogJSONOmitsEmptyOptionalFields(t *testing.T) {
	l := &Logger{enabled: true}
	out := captureStdout(t, func() { l.LogJSON(Entry{Server: "s", Method: "m"}) })
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tool", "client", "client_ip", "reason", "cache", "duration_ms", "status_code", "dlp", "findings"} {
		if _, ok := m[k]; ok {
			t.Errorf("empty field %q present in %s", k, out)
		}
	}
	for _, k := range []string{"timestamp", "server", "method", "allowed"} {
		if _, ok := m[k]; !ok {
			t.Errorf("required field %q missing from %s", k, out)
		}
	}
}
