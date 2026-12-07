package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const multiDocBase = "listen: \"127.0.0.1:0\"\nservers:\n  - name: a\n    url: http://127.0.0.1:1/mcp\n"

// A config file with settings after a "---" separator must fail the load.
// Before, only the first document was read, so an auth block placed after
// the separator was dropped and the gateway started with auth off (#192).
func TestLoadRejectsSecondDocument(t *testing.T) {
	const secret = "s3cr3t-token-value"
	cases := []struct {
		name string
		yaml string
		line string // where the extra document starts; "" when it does not parse
	}{
		{"auth after separator", multiDocBase + "---\nauth:\n  enabled: true\n  type: bearer\n  token: " + secret + "\n", "line 6"},
		{"empty first document", "---\n---\n" + multiDocBase + "auth:\n  enabled: true\n  type: bearer\n  token: " + secret + "\n", "line 3"},
		{"comment-only first document", "---\n# settings below\n---\n" + multiDocBase, "line 4"},
		{"after document end marker", multiDocBase + "...\n---\nauth: {enabled: true, type: bearer, token: " + secret + "}\n", "line 7"},
		{"empty document in between", multiDocBase + "---\n---\nlisten: \"127.0.0.1:1\"\n", "line 7"},
		{"empty mapping", multiDocBase + "---\n{}\n", "line 6"},
		{"scalar", multiDocBase + "---\n" + secret + "\n", "line 6"},
		{"empty string", multiDocBase + "---\n''\n", "line 6"},
		{"unknown key in second document", multiDocBase + "---\nnot_a_key: " + secret + "\n", "line 6"},
		{"broken second document", multiDocBase + "---\nauth: [" + secret + "\n", ""},
		{"same document twice", multiDocBase + "---\n" + multiDocBase, "line 6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadFromStringErr(tc.yaml)
			if err == nil {
				t.Fatalf("multi-document config loaded: %+v", cfg)
			}
			msg := err.Error()
			if !strings.Contains(msg, "more than one YAML document") {
				t.Errorf("error %q does not name the problem", msg)
			}
			if tc.line != "" && !strings.Contains(msg, tc.line+")") {
				t.Errorf("error %q does not point at %s", msg, tc.line)
			}
			for _, leak := range []string{secret, "not_a_key", "bearer"} {
				if strings.Contains(msg, leak) {
					t.Errorf("error %q echoes file content %q", msg, leak)
				}
			}
		})
	}
}

// One document is still fine with a leading "---", a closing "...", or
// separators that are followed by nothing but comments and blank lines.
func TestLoadAcceptsSingleDocumentForms(t *testing.T) {
	cases := map[string]string{
		"plain":                        multiDocBase,
		"leading separator":            "---\n" + multiDocBase,
		"comment then separator":       "# mcpx config\n---\n" + multiDocBase,
		"document end marker":          multiDocBase + "...\n",
		"trailing separator":           multiDocBase + "---\n",
		"trailing separator, no EOL":   multiDocBase + "---",
		"trailing separator + comment": multiDocBase + "---\n# end of file\n\n",
		"several trailing separators":  multiDocBase + "---\n---\n...\n---\n",
		"end marker then separator":    multiDocBase + "...\n---\n",
		"leading and trailing":         "---\n" + multiDocBase + "---\n",
		"trailing null":                multiDocBase + "---\n~\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadFromStringErr(body)
			if err != nil {
				t.Fatalf("single-document config rejected: %v", err)
			}
			if len(cfg.Servers) != 1 || cfg.Servers[0].Name != "a" || cfg.Listen != "127.0.0.1:0" {
				t.Fatalf("config not read from the document: %+v", cfg)
			}
		})
	}
}

// Files with no settings at all keep loading with the defaults.
func TestLoadEmptyFormsKeepDefaults(t *testing.T) {
	for name, body := range map[string]string{
		"empty file":      "",
		"only comments":   "# nothing here\n",
		"only separator":  "---\n",
		"only separators": "---\n---\n# c\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadFromStringErr(body)
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if cfg.Listen != ":8080" {
				t.Fatalf("listen = %q, want the default", cfg.Listen)
			}
		})
	}
}

// Unknown keys in the first document are still reported as before when a
// second document follows: the strict decode runs first.
func TestLoadMultiDocumentStillStrictOnFirst(t *testing.T) {
	_, err := loadFromStringErr(multiDocBase + "allowed_hostz: [x]\n---\nlisten: \":1\"\n")
	if err == nil {
		t.Fatal("loaded")
	}
	if !strings.Contains(err.Error(), "allowed_hostz") {
		t.Fatalf("error %q does not name the unknown key", err)
	}
}

// LoadSkippingSpecURLs (used by mcpx scan) applies the same rule.
func TestLoadSkippingSpecURLsRejectsSecondDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	if err := os.WriteFile(path, []byte(multiDocBase+"---\nauth: {enabled: true, type: none}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSkippingSpecURLs(path); err == nil || !strings.Contains(err.Error(), "more than one YAML document") {
		t.Fatalf("err = %v, want the single-document error", err)
	}
}

// More rejected shapes: line endings, a BOM, content on the separator line,
// a "..." end marker with no "---", a %YAML directive, a later document that
// is not the second, and a tagged null that carries text.
func TestLoadRejectsLaterDocumentShapes(t *testing.T) {
	const secret = "SEKRET123"
	crlf := strings.ReplaceAll(multiDocBase, "\n", "\r\n")
	cases := []struct {
		name string
		yaml string
		line string
	}{
		{"CRLF line endings", crlf + "---\r\nauth: {enabled: true, type: bearer, token: " + secret + "}\r\n", "line 6"},
		{"UTF-8 BOM", "\xef\xbb\xbf" + multiDocBase + "---\nauth: {enabled: true, type: bearer, token: " + secret + "}\n", "line 6"},
		{"separator with comment", multiDocBase + "--- # more\nauth: {enabled: true, type: bearer, token: " + secret + "}\n", "line 6"},
		{"inline mapping on separator line", multiDocBase + "--- {auth: {enabled: true, type: bearer, token: " + secret + "}}\n", "line 5"},
		// No document start after "...": the later document does not parse,
		// so the error has no line.
		{"end marker then content, no separator", multiDocBase + "...\nauth:\n  enabled: true\n  type: bearer\n  token: " + secret + "\n", ""},
		{"YAML directive", multiDocBase + "...\n%YAML 1.1\n---\nauth: {enabled: true, type: bearer, token: " + secret + "}\n", "line 8"},
		{"third document", multiDocBase + "---\n---\ntoken: " + secret + "\n", "line 7"},
		{"tagged null with text", multiDocBase + "--- !!null " + secret + "\n", "line 5"},
		{"tagged null", multiDocBase + "--- !!null\n", "line 5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadFromStringErr(tc.yaml)
			if err == nil {
				t.Fatalf("multi-document config loaded: %+v", cfg)
			}
			msg := err.Error()
			if !strings.Contains(msg, "more than one YAML document") {
				t.Errorf("error %q does not name the problem", msg)
			}
			if strings.Contains(msg, `"---"`) {
				t.Errorf("error %q blames a --- separator, which the file may not have", msg)
			}
			if tc.line == "" {
				if strings.Contains(msg, "line") {
					t.Errorf("error %q has a line, want none", msg)
				}
			} else if !strings.Contains(msg, "a later document with content starts at "+tc.line+")") {
				t.Errorf("error %q does not point at %s", msg, tc.line)
			}
			if strings.Contains(msg, "second") {
				t.Errorf("error %q calls the document the second one", msg)
			}
			if strings.Contains(msg, secret) {
				t.Errorf("error %q echoes file content", msg)
			}
		})
	}
}

// The yaml scanner reads ahead, so some broken later documents fail the
// decode of the first one with a plain yaml syntax error instead of the
// multi-document error. They must still be rejected without echoing the
// content.
func TestLoadRejectsUnscannableLaterDocument(t *testing.T) {
	const secret = "SEKRET123"
	for name, tail := range map[string]string{
		"tab indent":        "---\n\t" + secret + "\n",
		"unclosed tag":      "---\n!<" + secret + " x\n",
		"invalid UTF-8":     "---\n" + secret + "\xff\xfe\n",
		"control character": "---\n" + secret + "\x01\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadFromStringErr(multiDocBase + tail)
			if err == nil {
				t.Fatalf("config loaded: %+v", cfg)
			}
			if !strings.HasPrefix(err.Error(), "parsing config file: ") {
				t.Errorf("error %q is not a parse error", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error %q echoes file content", err)
			}
		})
	}
}

// YAML nulls after a separator hold nothing and are still accepted.
func TestLoadAcceptsTrailingNullDocument(t *testing.T) {
	for _, tail := range []string{"--- ~\n", "--- null\n", "---\nnull\n", "---\nNull\n", "---\nNULL\n", "--- # done\n", "---\r\n"} {
		cfg, err := loadFromStringErr(multiDocBase + tail)
		if err != nil {
			t.Errorf("%q: rejected: %v", tail, err)
			continue
		}
		if len(cfg.Servers) != 1 {
			t.Errorf("%q: config not read: %+v", tail, cfg)
		}
	}
}
