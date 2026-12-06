package config

import (
	"fmt"

	"github.com/rohitgollarahalli/mcpx/internal/dlp"
)

// DLPConfig is inspection.dlp: detect secrets and card or bank numbers in
// tool-call arguments and in tool results. Everything is off by default.
type DLPConfig struct {
	// Arguments: "off" (default), "warn" (audit and count only) or "block"
	// (refuse the call). Redacting arguments is not offered: silently
	// changing what the model asked for is worse than refusing.
	Arguments string `yaml:"arguments"`
	// Results: "off" (default), "warn", "redact" (replace each match with
	// [REDACTED:<rule>]) or "block" (replace the reply with an error).
	Results string `yaml:"results"`
	// Builtin lists rule groups: private_key, jwt, cloud_keys, vcs_tokens,
	// payment_card, iban. Unset means the first four; an empty list means none.
	Builtin []string `yaml:"builtin"`
	// Custom adds RE2 patterns; each match is reported under its name.
	Custom []DLPCustomRule `yaml:"custom"`
	// AllowTools lists tools exempt from the check (both directions).
	AllowTools []string `yaml:"allow_tools"`
}

// DLPCustomRule is one entry of inspection.dlp.custom.
type DLPCustomRule struct {
	Name  string `yaml:"name"`
	Regex string `yaml:"regex"`
}

// Active reports whether any direction is switched on.
func (d *DLPConfig) Active() bool {
	return d != nil && (d.Arguments != "" && d.Arguments != "off" || d.Results != "" && d.Results != "off")
}

// Scanner builds the rule set. It is the same call validate makes, so a
// config that validates always builds.
func (d *DLPConfig) Scanner() (*dlp.Scanner, error) {
	custom := make([]dlp.CustomRule, len(d.Custom))
	for i, c := range d.Custom {
		custom[i] = dlp.CustomRule{Name: c.Name, Regex: c.Regex}
	}
	return dlp.New(d.Builtin, custom)
}

func (d *DLPConfig) validate() error {
	switch d.Arguments {
	case "", "off", "warn", "block":
	default:
		return fmt.Errorf("inspection.dlp.arguments must be \"off\", \"warn\", or \"block\" (got %q)", d.Arguments)
	}
	switch d.Results {
	case "", "off", "warn", "redact", "block":
	default:
		return fmt.Errorf("inspection.dlp.results must be \"off\", \"warn\", \"redact\", or \"block\" (got %q)", d.Results)
	}
	s, err := d.Scanner()
	if err != nil {
		return fmt.Errorf("inspection.dlp: %w", err)
	}
	if d.Active() && s.Empty() {
		return fmt.Errorf("inspection.dlp is on but has no rules: list inspection.dlp.builtin groups or inspection.dlp.custom patterns")
	}
	for _, t := range d.AllowTools {
		if t == "" {
			return fmt.Errorf("inspection.dlp.allow_tools must not contain an empty name")
		}
	}
	return nil
}
