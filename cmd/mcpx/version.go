package main

import (
	"runtime/debug"
	"strings"
)

// resolveVersion fills in version metadata for builds that did not get
// GoReleaser's -ldflags (go install, go build, the from-source Dockerfile).
// Values set by ldflags always win. Otherwise the module version recorded by
// `go install module@vX.Y.Z` is used, and the VCS stamp supplies commit and
// date when present. A local build reports version "dev".
//
// An empty ldflags value (-X main.version=$VERSION with VERSION unset) counts
// as not set, so it falls back the same way. One leading "v" before a digit
// is dropped from an ldflags version ("v1.2.3" is "1.2.3"): versionString
// adds the "v" itself, and /health and /metrics report the version without it.
func resolveVersion(v, c, d string, bi *debug.BuildInfo) (string, string, string) {
	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "none"
	}
	if d == "" {
		d = "unknown"
	}
	if v != "dev" {
		if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
			v = v[1:]
		}
		return v, c, d
	}
	if bi == nil {
		return v, c, d
	}
	if mv := bi.Main.Version; mv != "" && mv != "(devel)" {
		v = strings.TrimPrefix(mv, "v")
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if c == "none" && s.Value != "" {
				c = s.Value
				if len(c) > 7 {
					c = c[:7]
				}
			}
		case "vcs.time":
			if d == "unknown" && s.Value != "" {
				d = s.Value
			}
		}
	}
	return v, c, d
}

func init() {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		bi = nil
	}
	version, commit, date = resolveVersion(version, commit, date, bi)
}
