package mcp

import (
	"strings"
	"testing"
)

// FoldKey must agree with strings.EqualFold, which is how Go's decoder
// matches struct fields to JSON keys.
func TestFoldKey(t *testing.T) {
	for _, c := range []struct {
		a, b string
	}{
		{"path", "Path"}, {"path", "PATH"}, {"ks", "Ks"}, {"ks", "kſ"},
		{"ks", "Kſ"}, {"é", "É"}, {"a", "b"}, {"path", "paths"}, {"", ""},
	} {
		if got, want := FoldKey(c.a) == FoldKey(c.b), strings.EqualFold(c.a, c.b); got != want {
			t.Errorf("FoldKey(%q)==FoldKey(%q) is %v, EqualFold says %v", c.a, c.b, got, want)
		}
	}
}
