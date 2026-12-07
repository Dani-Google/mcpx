package scan

import (
	"bytes"
	"context"
	"runtime"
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

func skipNoSh(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
}

func bannerServer(banner string) Server {
	// printf interprets the escapes in banner; exec so the kill reaches sleep.
	return Server{Name: "banner", Transport: "stdio", Command: "sh",
		Args: []string{"-c", "printf '" + banner + "\\n'; exec sleep 30"}}
}

func TestBannerOnStdoutNamedInError(t *testing.T) {
	skipNoSh(t)
	_, err := Fetch(context.Background(), bannerServer("Welcome to server v1"), 3*time.Second, "test")
	if err == nil || !strings.Contains(err.Error(), "server wrote non-JSON to stdout: Welcome to server v1") {
		t.Fatalf("err = %v, want the banner named", err)
	}
}

func TestBannerShownWithVerbose(t *testing.T) {
	skipNoSh(t)
	var out bytes.Buffer
	_, err := fetch(context.Background(), bannerServer("Welcome to server v1"), 3*time.Second, "test", config.DefaultLimits(), &out)
	if err == nil {
		t.Fatal("expected failure")
	}
	if want := "[banner] non-JSON on stdout: Welcome to server v1\n"; out.String() != want {
		t.Fatalf("verbose output = %q, want %q", out.String(), want)
	}
}

func TestBannerIsSanitized(t *testing.T) {
	skipNoSh(t)
	var out bytes.Buffer
	s := bannerServer(`\033[2K\033]0;pwned\007hello\342\200\256evil`)
	_, err := fetch(context.Background(), s, 3*time.Second, "test", config.DefaultLimits(), &out)
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") || !strings.Contains(err.Error(), `non-JSON to stdout: hello\u{202E}evil`) {
		t.Fatalf("error not sanitized: %v", err)
	}
	if strings.ContainsAny(out.String(), "\x1b\x07") || !strings.Contains(out.String(), `hello\u{202E}evil`) {
		t.Fatalf("verbose not sanitized: %q", out.String())
	}
}

func TestHealthyServerWithNoNoise(t *testing.T) {
	var out bytes.Buffer
	cfg := helperServer(t, "", tool("a", "A."))
	s := Server{Name: "ok", Transport: "stdio", Command: cfg["command"].(string), Args: cfg["args"].([]string), Env: cfg["env"].(map[string]string)}
	inv, err := fetch(context.Background(), s, 5*time.Second, "test", config.DefaultLimits(), &out)
	if err != nil || len(inv.Tools) != 1 || out.Len() != 0 {
		t.Fatalf("err=%v out=%q", err, out.String())
	}
}

func TestNonObjectJSONIsNotCalledNonJSON(t *testing.T) {
	skipNoSh(t)
	_, err := Fetch(context.Background(), bannerServer(`[1,2]`), 2*time.Second, "test")
	if err == nil || strings.Contains(err.Error(), "non-JSON") {
		t.Fatalf("valid JSON misreported: %v", err)
	}
}

func TestBannerAfterLongEscapePadding(t *testing.T) {
	skipNoSh(t)
	pad := strings.Repeat(`\033[0m`, 400)
	_, err := Fetch(context.Background(), bannerServer(pad+"Welcome v1"), 2*time.Second, "test")
	if err == nil || !strings.Contains(err.Error(), "non-JSON to stdout: Welcome v1") {
		t.Fatalf("err = %v", err)
	}
}

// A server that leaves a grandchild holding its stdout must not make the
// scan hang when the client is closed (issue #161).
func TestFetchStdioGrandchildHoldingStdout(t *testing.T) {
	cfg := helperServer(t, "", tool("a", "A."))
	env := cfg["env"].(map[string]string)
	env["MCPX_SCAN_GRANDCHILD"] = "1"
	s := Server{Name: "gc", Transport: "stdio", Command: cfg["command"].(string), Args: cfg["args"].([]string), Env: env}
	type result struct {
		inv *Inventory
		err error
	}
	done := make(chan result, 1)
	go func() {
		inv, err := Fetch(context.Background(), s, 5*time.Second, "test")
		done <- result{inv, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || len(r.inv.Tools) != 1 {
			t.Fatalf("inv=%+v err=%v", r.inv, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Fetch still blocked: a grandchild holding stdout stalled Close")
	}
}
