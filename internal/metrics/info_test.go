package metrics

import (
	"strings"
	"testing"
)

// infoLine returns the one mcpx_info sample line from a scrape.
func infoLine(t *testing.T, c *Collector) string {
	t.Helper()
	var found []string
	for _, l := range strings.Split(getMetrics(t, c), "\n") {
		if strings.HasPrefix(l, "mcpx_info{") {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one mcpx_info sample, got %d: %q", len(found), found)
	}
	return found[0]
}

func TestInfoReportsBuildVersion(t *testing.T) {
	c := New()
	c.SetBuildInfo("9.9.9", "abc1234")
	if got, want := infoLine(t, c), `mcpx_info{version="9.9.9",commit="abc1234"} 1`; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// A collector nobody told the version must not claim one (it used to say
// 0.1.0 for every build).
func TestInfoWithoutBuildInfoIsUnknown(t *testing.T) {
	if got, want := infoLine(t, New()), `mcpx_info{version="unknown",commit="unknown"} 1`; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	c := New()
	c.SetBuildInfo("", "")
	if got, want := infoLine(t, c), `mcpx_info{version="unknown",commit="unknown"} 1`; got != want {
		t.Fatalf("empty values: got  %s\nwant %s", got, want)
	}
}

// The version comes from -ldflags, so it can hold anything. Whatever it is,
// the scrape must stay one valid sample line.
func TestInfoLabelValuesAreEscaped(t *testing.T) {
	tests := []struct{ name, version, commit, want string }{
		{"quote", `1.0"} 1` + "\n" + `evil{x="y`, "c", `mcpx_info{version="1.0\"} 1\nevil{x=\"y",commit="c"} 1`},
		{"backslash", `a\b`, `c\`, `mcpx_info{version="a\\b",commit="c\\"} 1`},
		{"control characters", "1.0\r\n2.0\x00\t3", "c", `mcpx_info{version="1.0 \n2.0  3",commit="c"} 1`},
		{"invalid utf-8", "1.0\xff", "c", "mcpx_info{version=\"1.0\uFFFD\",commit=\"c\"} 1"},
		{"DEL", "1.0\x7f2", "c", `mcpx_info{version="1.0 2",commit="c"} 1`},
		{"run of invalid bytes is one U+FFFD", "1.0\xff\xfe", "c", "mcpx_info{version=\"1.0\uFFFD\",commit=\"c\"} 1"},
		{"semver build metadata", "0.4.0-rc.1+build.5", "0123456", `mcpx_info{version="0.4.0-rc.1+build.5",commit="0123456"} 1`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New()
			c.SetBuildInfo(tt.version, tt.commit)
			body := getMetrics(t, c)
			if !strings.Contains(body, tt.want+"\n") {
				t.Fatalf("scrape lacks %q:\n%s", tt.want, body[:200])
			}
			if strings.Contains(body, "\nevil{") || strings.ContainsAny(body, "\r\x00\t\x7f") {
				t.Fatalf("label value broke out of its line:\n%s", body[:200])
			}
		})
	}
}

func TestSetBuildInfoConcurrentWithScrape(t *testing.T) {
	c := New()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			c.SetBuildInfo("1.2.3", "abc")
		}
	}()
	for i := 0; i < 200; i++ {
		_ = getMetrics(t, c)
	}
	<-done
}
