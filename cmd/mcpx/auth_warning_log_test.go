package main

import (
	"bufio"
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// runMainEnv makes the test binary run the real main() instead of the tests,
// so the startup path can be checked from a child process.
const runMainEnv = "MCPX_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main() // parses os.Args itself; ends when the parent kills it
		return
	}
	// A fake stdio MCP server for the reload tests (stdio_reload_test.go).
	switch os.Getenv(stdioHelperEnv) {
	case "1":
		stdioHelperMain()
		os.Exit(0)
	case "exit":
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const authIgnoredText = "so it is ignored and requests need no credentials"

// parkedAuthConfigs are auth blocks that carry credentials but leave auth
// off. Each must produce the warning, naming the keys and not the values.
var parkedAuthConfigs = map[string]struct{ block, sets string }{
	"disabled bearer block": {"auth:\n  enabled: false\n  type: bearer\n  token: hunter2-value\n", "auth block sets type, token but"},
	"disabled none, token":  {"auth:\n  enabled: false\n  type: none\n  token: hunter2-value\n", "auth block sets token but"},
	"enabled none, token":   {"auth:\n  enabled: true\n  type: none\n  token: hunter2-value\n", "auth block sets token but"},
}

func checkAuthIgnoredLog(t *testing.T, logs, sets string) {
	t.Helper()
	var warn string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, authIgnoredText) {
			warn = line
		}
	}
	if warn == "" {
		t.Fatalf("no auth-ignored warning in the log:\n%s", logs)
	}
	if !strings.Contains(warn, "WARN") {
		t.Errorf("auth-ignored line is not a WARN: %s", warn)
	}
	if !strings.Contains(warn, sets) {
		t.Errorf("warning = %q, want it to contain %q", warn, sets)
	}
	if strings.Contains(logs, "hunter2") {
		t.Errorf("log leaks the configured token:\n%s", logs)
	}
}

// Startup: the real main(), run in a child process, logs the warning before
// it starts serving.
func TestStartupWarnsOnIgnoredAuthBlock(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range parkedAuthConfigs {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcpx.yaml")
			writeConfig(t, path, "listen: 127.0.0.1:0\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"+tc.block)

			cmd := exec.Command(exe, "-c", path) //nolint:gosec // the test binary itself
			cmd.Env = append(os.Environ(), runMainEnv+"=1")
			stderr, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan string, 1)
			go func() {
				var logs strings.Builder
				sc := bufio.NewScanner(stderr)
				for sc.Scan() {
					logs.WriteString(sc.Text() + "\n")
					if strings.Contains(sc.Text(), "mcpx gateway starting") {
						break
					}
				}
				done <- logs.String()
			}()
			var logs string
			select {
			case logs = <-done:
			case <-time.After(30 * time.Second):
				t.Error("gateway did not log its startup line within 30s")
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if t.Failed() {
				return
			}
			if !strings.Contains(logs, "mcpx gateway starting") {
				t.Fatalf("gateway did not start:\n%s", logs)
			}
			if !strings.Contains(logs, "auth=false") {
				t.Errorf("startup line does not report auth=false:\n%s", logs)
			}
			checkAuthIgnoredLog(t, logs, tc.sets)
		})
	}
}

// Reload: reloader.apply (the SIGHUP and -watch path) logs the warning too.
func TestReloadWarnsOnIgnoredAuthBlock(t *testing.T) {
	for name, tc := range parkedAuthConfigs {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcpx.yaml")
			writeConfig(t, path, authTestBase)
			initial, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			rl := newTestReloader(t, initial)

			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			// A config with no auth block has nothing to warn about.
			if err := rl.apply(initial); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(buf.String(), authIgnoredText) {
				t.Fatalf("warning without an auth block:\n%s", buf.String())
			}

			writeConfig(t, path, authTestBase+tc.block)
			if err := rl.loadAndApply(path); err != nil {
				t.Fatalf("reload was rejected: %v", err)
			}
			checkAuthIgnoredLog(t, buf.String(), tc.sets)
		})
	}
}
