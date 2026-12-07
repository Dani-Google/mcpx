package main

import (
	"runtime/debug"
	"strings"
	"testing"
)

// An empty -X value is the same as no value, and an ldflags version loses
// one leading "v", so `mcpx version`, the startup log, /health and /metrics
// (which all read these variables) agree.
func TestResolveVersionEmptyAndPrefixedLdflags(t *testing.T) {
	vcs := &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123"},
		{Key: "vcs.time", Value: "2026-11-22T10:00:00Z"},
	}}
	tagged := &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}}
	tests := []struct {
		name                string
		v, c, d             string
		bi                  *debug.BuildInfo
		wantV, wantC, wantD string
		wantString          string
	}{
		{"all empty, no build info", "", "", "", nil, "dev", "none", "unknown", "mcpx dev"},
		{"all empty, vcs stamp", "", "", "", vcs, "dev", "0123456", "2026-11-22T10:00:00Z", "mcpx dev"},
		{"all empty, go install tag", "", "", "", tagged, "0.2.0", "none", "unknown", "mcpx v0.2.0 (commit none, built unknown)"},
		{"version set, commit and date empty", "1.2.3", "", "", vcs, "1.2.3", "none", "unknown", "mcpx v1.2.3 (commit none, built unknown)"},
		{"leading v", "v1.2.3", "abc1234", "d", nil, "1.2.3", "abc1234", "d", "mcpx v1.2.3 (commit abc1234, built d)"},
		{"only one v is dropped", "vv1.2.3", "c", "d", nil, "vv1.2.3", "c", "d", "mcpx vvv1.2.3 (commit c, built d)"},
		{"v before a letter stays", "vnext", "c", "d", nil, "vnext", "c", "d", "mcpx vvnext (commit c, built d)"},
		{"a bare v stays", "v", "c", "d", nil, "v", "c", "d", "mcpx vv (commit c, built d)"},
		{"no v", "1.2.3", "c", "d", nil, "1.2.3", "c", "d", "mcpx v1.2.3 (commit c, built d)"},
	}
	oldV, oldC, oldD := version, commit, date
	t.Cleanup(func() { version, commit, date = oldV, oldC, oldD })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, c, d := resolveVersion(tt.v, tt.c, tt.d, tt.bi)
			if v != tt.wantV || c != tt.wantC || d != tt.wantD {
				t.Fatalf("got (%q,%q,%q), want (%q,%q,%q)", v, c, d, tt.wantV, tt.wantC, tt.wantD)
			}
			// What the four outputs then show.
			version, commit, date = v, c, d
			if got := versionString(); got != tt.wantString {
				t.Errorf("versionString() = %q, want %q", got, tt.wantString)
			}
			want := `mcpx_info{version="` + tt.wantV + `",commit="` + tt.wantC + `"} 1` + "\n"
			if body := scrape(t, newCollector()); !strings.Contains(body, want) {
				t.Errorf("/metrics lacks %q", want)
			}
		})
	}
}

func TestBuildInfoVersion(t *testing.T) {
	vcs := []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123"},
		{Key: "vcs.time", Value: "2026-11-22T10:00:00Z"},
	}
	tests := []struct {
		name                string
		ldVersion           string
		bi                  *debug.BuildInfo
		wantV, wantC, wantD string
	}{
		{"ldflags win", "0.2.0", &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}, "0.2.0", "none", "unknown"},
		{"go install tag", "dev", &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}, Settings: vcs}, "0.2.0", "0123456", "2026-11-22T10:00:00Z"},
		{"local devel build", "dev", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: vcs}, "dev", "0123456", "2026-11-22T10:00:00Z"},
		{"no build info", "dev", nil, "dev", "none", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, c, d := resolveVersion(tt.ldVersion, "none", "unknown", tt.bi)
			if v != tt.wantV || c != tt.wantC || d != tt.wantD {
				t.Fatalf("got (%q,%q,%q), want (%q,%q,%q)", v, c, d, tt.wantV, tt.wantC, tt.wantD)
			}
		})
	}
}
