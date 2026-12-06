package scan

import (
	"strings"
	"testing"
)

// hostileName holds an ANSI color, an OSC title, a right-to-left override and a tab.
const hostileName = "evil\x1b[31mRED\x1b]0;pwned\x07\u202Eabc\tdef"

func assertSafeTerminalText(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\x07", "\u202E", "\t", "pwned", "[31m"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%q", bad, out)
		}
	}
}

func TestTextReportSanitizesServerName(t *testing.T) {
	r := &Report{
		Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: 2}},
		Servers: []ServerResult{
			{Server: Server{Name: hostileName, Transport: "stdio", Command: "x\x1b[2J"}, Tools: []string{"t\x1b[1m"}},
			{Server: Server{Name: hostileName + "2", Transport: "stdio", Command: "y"}, Error: "boom \x1b]0;pwned\x07"},
		},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t\x1b[1m", Location: "loc\u202E", Message: "msg\x1b[31m " + hostileName}},
	}
	out := text(r, TextOptions{})
	assertSafeTerminalText(t, out)
	if !strings.Contains(out, "evilRED") || !strings.Contains(out, `\u{202E}abc def`) {
		t.Errorf("cleaned name should stay readable:\n%s", out)
	}
}

func TestSafeText(t *testing.T) {
	got := SafeText(hostileName)
	if got != `evilRED\u{202E}abc def` {
		t.Errorf("SafeText = %q", got)
	}
}

func TestSarifAndJSONKeepRawName(t *testing.T) {
	r := &Report{
		Configs:  []ConfigFile{{Path: "c.json", Client: "test", Servers: 1}},
		Servers:  []ServerResult{{Server: Server{Name: hostileName, Transport: "stdio", Command: "x"}, Tools: []string{"t"}}},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t", Location: "description", Message: "m"}},
	}
	var b strings.Builder
	if err := r.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `\u001b[31m`) || !strings.Contains(b.String(), "\u202E") {
		t.Errorf("JSON should keep the raw name (escaped by JSON encoding):\n%s", b.String())
	}
}

func TestSarifFingerprintKeepsRawServerName(t *testing.T) {
	r := &Report{
		Configs:  []ConfigFile{{Path: "c.json", Client: "test", Servers: 1}},
		Servers:  []ServerResult{{Server: Server{Name: hostileName, Transport: "stdio", Command: "x"}, Tools: []string{"t"}}},
		Findings: []Finding{{RuleID: "MCPX001", Rule: "r", Severity: SevHigh, Server: hostileName, Tool: "t", Location: "description", Message: "m"}},
	}
	var b strings.Builder
	if err := r.WriteSARIF(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"mcpx/v1": "MCPX001:evil\u001b[31mRED`) {
		t.Errorf("SARIF fingerprint changed, want the raw server name:\n%s", b.String())
	}
}

func TestTextReportSanitizesAllBranches(t *testing.T) {
	r := &Report{
		Configs: []ConfigFile{{Path: "/x/" + hostileName + ".json", Client: hostileName, Servers: -1}, {Path: "/y/" + hostileName, Client: hostileName, Servers: 1}},
		Servers: []ServerResult{
			{Server: Server{Name: hostileName, Transport: "http", URL: "http://h/" + hostileName}, Tools: []string{"a" + hostileName, "b" + hostileName}, Error: "late " + hostileName},
		},
		Findings: []Finding{
			{RuleID: "MCPX012", Rule: "high-risk-capability", Severity: SevInfo, Server: hostileName, Tool: "a" + hostileName, Location: "loc" + hostileName, Message: "m" + hostileName},
			{RuleID: "MCPX001", Rule: "hidden-unicode", Severity: SevHigh, Server: hostileName, Location: "loc" + hostileName, Message: "m", Evidence: "ev" + hostileName},
		},
	}
	for _, o := range []TextOptions{{}, {Verbose: true}} {
		assertSafeTerminalText(t, text(r, o))
	}
	r.Servers[0].Source, r.Servers[0].Client = "/z/"+hostileName, hostileName
	var b strings.Builder
	r.WriteGatewayConfig(&b)
	// The config is data (quoted values keep the name); comments must not
	// carry raw control characters or break onto a new YAML line.
	for _, bad := range []string{"\x1b", "\x07", "\u202E", "\t"} {
		if strings.Contains(b.String(), bad) {
			t.Errorf("emit-config contains %q:\n%q", bad, b.String())
		}
	}
	if strings.Contains(b.String(), "# from /z/evilRED") == false {
		t.Errorf("emit-config comment not sanitized:\n%s", b.String())
	}
}
