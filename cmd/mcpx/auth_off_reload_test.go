package main

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

const authOffText = "config reload turned auth off"

const bearerBlock = "auth:\n  enabled: true\n  type: bearer\n  token: hunter2-value\n"

// A reload that takes auth from on to off is logged at WARN, whichever path
// (SIGHUP or -watch) delivered it (#193). Other transitions stay quiet.
func TestReloadWarnsWhenAuthTurnsOff(t *testing.T) {
	cases := []struct {
		name          string
		before, after string
		want          bool
	}{
		{"on to no block", bearerBlock, "", true},
		{"on to disabled", bearerBlock, "auth:\n  enabled: false\n", true},
		{"on to type none", bearerBlock, "auth:\n  enabled: true\n  type: none\n", true},
		{"on to on", bearerBlock, bearerBlock, false},
		{"off to on", "", bearerBlock, false},
		{"off to off", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcpx.yaml")
			writeConfig(t, path, authTestBase+tc.before)
			initial, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			rl := newTestReloader(t, initial)

			var buf bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			writeConfig(t, path, authTestBase+tc.after)
			if err := rl.loadAndApply(path); err != nil {
				t.Fatalf("reload was rejected: %v", err)
			}
			logs := buf.String()
			got := strings.Contains(logs, authOffText)
			if got != tc.want {
				t.Fatalf("auth-off warning logged = %v, want %v:\n%s", got, tc.want, logs)
			}
			if got && !strings.Contains(logs, "level=WARN msg=\""+authOffText) {
				t.Errorf("auth-off line is not a WARN:\n%s", logs)
			}
			if strings.Contains(logs, "hunter2") {
				t.Errorf("log leaks the token:\n%s", logs)
			}

			// A second identical reload does not repeat the warning.
			buf.Reset()
			if err := rl.loadAndApply(path); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(buf.String(), authOffText) {
				t.Errorf("warning repeated on a reload that changed nothing:\n%s", buf.String())
			}
		})
	}
}
