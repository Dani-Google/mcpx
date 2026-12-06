package scan

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func infoReport(servers map[string][]string) *Report {
	r := &Report{Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: len(servers)}}}
	for name, tools := range servers {
		r.Servers = append(r.Servers, ServerResult{Server: Server{Name: name, Transport: "stdio", Command: "x"}, Tools: tools})
		for _, tl := range tools {
			r.Findings = append(r.Findings, Finding{RuleID: "MCPX012", Rule: "high-risk-capability", Severity: SevInfo, Server: name, Tool: tl, Location: "annotations.destructiveHint", Message: "Server marks this tool as able to change state"})
		}
	}
	return r
}

func text(r *Report, o TextOptions) string {
	var b bytes.Buffer
	r.WriteText(&b, o)
	return b.String()
}

func TestInfoOnlyServerIsNotNoIssuesAndIsFolded(t *testing.T) {
	var tools []string
	for i := 0; i < 18; i++ {
		tools = append(tools, fmt.Sprintf("browser_t%02d", i))
	}
	out := text(infoReport(map[string][]string{"playwright": tools}), TextOptions{})
	if strings.Contains(out, "no issues") {
		t.Errorf("INFO findings listed under a 'no issues' claim:\n%s", out)
	}
	if !strings.Contains(out, "no warnings") || !strings.Contains(out, "18 notes") {
		t.Errorf("status should say no warnings and count the notes:\n%s", out)
	}
	if n := strings.Count(out, "high-risk-capability"); n != 1 {
		t.Errorf("want one folded line, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "18 tools: browser_t00, browser_t01, browser_t02, browser_t03, browser_t04, +13 more") {
		t.Errorf("folded line missing tool list:\n%s", out)
	}
	if !strings.Contains(out, "no warnings, 18 info notes") {
		t.Errorf("summary wording:\n%s", out)
	}
}

func TestVerboseListsEveryInfoFinding(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a", "b", "c"}}), TextOptions{Verbose: true})
	if n := strings.Count(out, "high-risk-capability"); n != 3 {
		t.Errorf("want 3 lines in verbose mode, got %d:\n%s", n, out)
	}
}

func TestCleanServerStillSaysNoIssues(t *testing.T) {
	r := &Report{Configs: []ConfigFile{{Path: "c.json", Servers: 1}}, Servers: []ServerResult{{Server: Server{Name: "s", Transport: "stdio"}, Tools: []string{"a"}}}}
	out := text(r, TextOptions{})
	if !strings.Contains(out, "✓ no issues") || !strings.Contains(out, "no issues found") {
		t.Errorf("clean report:\n%s", out)
	}
}

func TestFoldingNeverHidesHigherSeverity(t *testing.T) {
	r := infoReport(map[string][]string{"s": {"delete_file"}})
	r.Findings = append(r.Findings, Finding{RuleID: "MCPX001", Rule: "hidden-unicode", Severity: SevCritical, Server: "s", Tool: "x", Location: "description", Message: "hidden"})
	r.Findings = append(r.Findings, Finding{RuleID: "MCPX011", Rule: "oversized-description", Severity: SevLow, Server: "s", Tool: "x", Location: "description", Message: "big"})
	out := text(r, TextOptions{})
	for _, want := range []string{"hidden-unicode", "oversized-description", "1 critical, 1 low, 1 info", "1 tool: delete_file"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no warnings") {
		t.Errorf("a critical finding must not read as 'no warnings':\n%s", out)
	}
}

func TestMinSeverityStillHidesInfo(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a"}}), TextOptions{MinSeverity: SevLow})
	if strings.Contains(out, "high-risk-capability") || !strings.Contains(out, "hidden") {
		t.Errorf("min-severity low should hide INFO:\n%s", out)
	}
}

func TestMinSeverityHidesNoteCountOnStatusLine(t *testing.T) {
	out := text(infoReport(map[string][]string{"s": {"a", "b"}}), TextOptions{MinSeverity: SevLow})
	if strings.Contains(out, "2 notes") {
		t.Errorf("notes advertised but hidden:\n%s", out)
	}
}
