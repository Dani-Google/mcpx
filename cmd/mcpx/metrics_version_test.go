package main

import (
	"strings"
	"testing"
)

// The collector main builds must report the version `mcpx version` prints
// (#183: it said 0.1.0 for every build).
func TestMetricsInfoMatchesVersionCommand(t *testing.T) {
	oldV, oldC := version, commit
	t.Cleanup(func() { version, commit = oldV, oldC })

	version, commit = "9.9.9", "abc1234"
	body := scrape(t, newCollector())
	if want := `mcpx_info{version="9.9.9",commit="abc1234"} 1` + "\n"; !strings.Contains(body, want) {
		t.Fatalf("/metrics lacks %q:\n%s", want, body[:200])
	}
	if vs := versionString(); !strings.Contains(vs, "v9.9.9") || !strings.Contains(vs, "commit abc1234") {
		t.Fatalf("versionString() = %q, expected the same version and commit", vs)
	}

	// A local build has no version; both places say "dev".
	version, commit = "dev", "none"
	body = scrape(t, newCollector())
	if want := `mcpx_info{version="dev",commit="none"} 1` + "\n"; !strings.Contains(body, want) {
		t.Fatalf("/metrics lacks %q:\n%s", want, body[:200])
	}
	if vs := versionString(); vs != "mcpx dev" {
		t.Fatalf("versionString() = %q", vs)
	}
}
