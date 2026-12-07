package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var infoLineRE = regexp.MustCompile(`(?m)^mcpx_info\{version="([^"]*)",commit="([^"]*)"\} 1$`)

// The real main(), run in a child process, must serve the same version on
// /metrics as on /health. TestMetricsInfoMatchesVersionCommand only proves
// newCollector() is right; this proves main() uses it (#183).
func TestMainServesBuildVersionOnMetrics(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Reserve a free port, then hand it to the gateway.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, "listen: "+addr+"\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n")
	cmd := exec.Command(exe, "-c", path) //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	go func() { // keep the pipe drained so the child never blocks on its log
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
		}
	}()

	get := func(p string) (string, error) {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + p)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	var healthBody string
	deadline := time.Now().Add(30 * time.Second)
	for {
		if healthBody, err = get("/health"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway did not answer on %s within 30s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	var health struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(healthBody), &health); err != nil || health.Version == "" {
		t.Fatalf("/health has no version (%v): %s", err, healthBody)
	}
	metricsBody, err := get("/metrics")
	if err != nil {
		t.Fatal(err)
	}
	m := infoLineRE.FindStringSubmatch(metricsBody)
	if m == nil {
		t.Fatalf("/metrics has no mcpx_info line:\n%s", firstLines(metricsBody, 5))
	}
	if m[1] == "unknown" || m[2] == "unknown" {
		t.Fatalf("main() did not tell the collector its build: %s", m[0])
	}
	if m[1] != health.Version {
		t.Fatalf("/metrics says version %q, /health says %q", m[1], health.Version)
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
