package scan

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

func TestCleanLine(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "hello world", "hello world"},
		{"utf8 untouched", "héllo ✓ 日本語 😀", "héllo ✓ 日本語 😀"},
		{"csi color", "\x1b[31mRED\x1b[0m done", "RED done"},
		{"csi params and intermediates", "a\x1b[1;38;5;196mb\x1b[?25lc\x1b[2 qd", "abcd"},
		{"csi cursor moves", "x\x1b[2K\x1b[1Ay\x1b[10;20Hz", "xyz"},
		{"osc title bel", "a\x1b]0;pwned\x07b", "ab"},
		{"osc title st", "a\x1b]0;pwned\x1b\\b", "ab"},
		{"osc unterminated", "a\x1b]0;pwned", "a"},
		{"dcs st", "a\x1bPq#0;2\x1b\\b", "ab"},
		{"two char escape", "a\x1b7b\x1bcd", "abd"},
		{"nF escape", "a\x1b(Bb", "ab"},
		{"c1 csi", "a\u009b31mb", "ab"},
		{"c1 osc", "a\u009d0;pwned\u009cb", "ab"},
		{"c1 other", "a\u0086b", "ab"},
		{"nel lf vt ff to space", "a\u0085b\vc\fd\ne", "a b c d e"},
		{"tab to space", "evil\ttext", "evil text"},
		{"line separators to space", "a\u2028b\u2029c", "a b c"},
		{"cr to space", "a\rb", "a b"},
		{"lone trailing esc", "text\x1b", "text"},
		{"esc before control", "a\x1b\x07b", "ab"},
		{"unterminated csi", "a\x1b[31", "a"},
		{"csi aborted by control", "a\x1b[3\x00b", "ab"},
		{"invalid utf8", "bad \xff byte", "bad � byte"},
		{"nul and del", "a\x00b\x7fc", "abc"},
		{"only escapes", "\x1b[31m\x1b[0m", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cleanLine(tt.in); got != tt.want {
				t.Fatalf("cleanLine(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestChildLine(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "hi", "[srv] hi"},
		{"bidi", "fake\u202eevil", `[srv] fake\u{202E}evil`},
		{"isolate", "a\u2066b", `[srv] a\u{2066}b`},
		{"zero width", "a\u200bb", `[srv] a\u{200B}b`},
		{"ansi and tab", "\x1b[31mRED\x1b[0m\tx", "[srv] RED x"},
		{"empty after clean", "\x1b[0m", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := childLine("srv", tt.in); got != tt.want {
				t.Fatalf("childLine = %q, want %q", got, tt.want)
			}
		})
	}
}

// The -v path must print through the same sanitizer as the error tail.
func TestVerboseStderrIsSanitized(t *testing.T) {
	var out bytes.Buffer
	s := Server{Name: "x", Transport: "stdio", Command: "sh",
		Args: []string{"-c", `printf 'a\033[31mR\033[0m\033]0;pwned\007 fake\342\200\256evil\tz\n' >&2; exit 1`}}
	_, err := fetch(context.Background(), s, 5*time.Second, "test", config.DefaultLimits(), &out)
	if err == nil {
		t.Fatal("expected failure")
	}
	got := out.String()
	want := "[x] aR fake\\u{202E}evil z\n"
	if got != want {
		t.Fatalf("verbose output = %q, want %q", got, want)
	}
	if !strings.Contains(err.Error(), `fake\u{202E}evil z`) || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Fatalf("tail not sanitized: %q", err)
	}
}

func TestChildLineSanitizesName(t *testing.T) {
	if got, want := childLine("\x1b[2Jfake\u202e", "x"), `[fake\u{202E}] x`; got != want {
		t.Fatalf("childLine = %q, want %q", got, want)
	}
}
