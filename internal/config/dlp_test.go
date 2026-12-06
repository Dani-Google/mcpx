package config

import (
	"strings"
	"testing"
)

func dlpYAML(block string) string {
	return "listen: \":8080\"\nservers:\n  - name: s\n    url: http://localhost:3001\ninspection:\n  dlp:\n" + block
}

func TestDLPConfigValid(t *testing.T) {
	cfg := loadFromString(t, dlpYAML(`    arguments: block
    results: redact
    builtin: [private_key, jwt, cloud_keys, vcs_tokens, payment_card, iban]
    custom:
      - { name: internal-id, regex: "ACME-[0-9]{8}" }
    allow_tools: [vault_read]
`))
	d := cfg.Inspection.DLP
	if d.Arguments != "block" || d.Results != "redact" || len(d.Custom) != 1 || d.AllowTools[0] != "vault_read" {
		t.Fatalf("parsed %+v", d)
	}
	if !d.Active() {
		t.Fatal("not active")
	}
}

func TestDLPConfigDefaultsOff(t *testing.T) {
	cfg := loadFromString(t, "listen: \":8080\"\nservers:\n  - name: s\n    url: http://localhost:3001\ninspection:\n  filter_tools_list: true\n")
	if cfg.Inspection.DLP.Active() {
		t.Fatal("dlp must be off by default")
	}
	// A dlp block with both directions off is allowed and inert, even with no rules.
	cfg = loadFromString(t, dlpYAML("    arguments: off\n    builtin: []\n"))
	if cfg.Inspection.DLP.Active() {
		t.Fatal("off must be inactive")
	}
}

func TestDLPConfigErrors(t *testing.T) {
	tests := []struct{ name, block, want string }{
		{"bad arguments", "    arguments: redact\n", "inspection.dlp.arguments"},
		{"bad results", "    results: sometimes\n", "inspection.dlp.results"},
		{"unknown group", "    results: warn\n    builtin: [nope]\n", "unknown built-in rule group"},
		{"duplicate group", "    results: warn\n    builtin: [jwt, jwt]\n", "listed twice"},
		{"no rules", "    results: warn\n    builtin: []\n", "no rules"},
		{"bad regex", "    results: warn\n    custom:\n      - { name: x, regex: \"(\" }\n", "invalid regex"},
		{"empty match", "    results: warn\n    custom:\n      - { name: x, regex: \"a*\" }\n", "empty string"},
		{"bad name", "    results: warn\n    custom:\n      - { name: \"A b\", regex: \"x\" }\n", "custom rule name"},
		{"empty allow", "    results: warn\n    allow_tools: [\"\"]\n", "allow_tools"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadFromStringErr(dlpYAML(tt.block))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}
