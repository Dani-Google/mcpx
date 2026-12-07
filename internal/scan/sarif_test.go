package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = os.Getenv("UPDATE_GOLDEN") != ""

func sampleReport() *Report {
	cfg := "/repo/.mcp.json"
	return &Report{
		Version: "0.3.0",
		Findings: []Finding{
			{RuleID: "MCPX002", Rule: "prompt-injection", Severity: SevHigh, Server: "evil", Tool: "add", Location: "description", Message: "Hidden instructions", Evidence: "ignore previous", Source: cfg, Line: 7},
			{RuleID: "MCPX011", Rule: "oversized-description", Severity: SevLow, Server: "evil", Tool: "add", Location: "description", Message: "Long", Source: "/home/u/.cursor/mcp.json"},
			{RuleID: "MCPX008", Rule: "encoded-payload", Severity: SevMedium, Server: "notes", Tool: "n", Location: "description", Message: "Blob", Source: cfg, Line: 12},
		},
	}
}

func TestSARIFGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteSARIFRoot(&buf, "/repo"); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.sarif.golden")
	if updateGolden {
		if err := os.WriteFile(golden, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("SARIF output differs from %s (run with UPDATE_GOLDEN=1 to refresh):\n%s", golden, buf.String())
	}
}

// TestSARIFStructure checks the SARIF 2.1.0 requirements GitHub code
// scanning enforces, offline: the official JSON schema is not vendored.
func TestSARIFStructure(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleReport().WriteSARIFRoot(&buf, "/repo"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID      string `json:"id"`
						HelpURI string `json:"helpUri"`
						Help    struct {
							Text, Markdown string
						} `json:"help"`
						Short struct{ Text string } `json:"shortDescription"`
						Props struct {
							Score string `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct{ Text string }
				Locations []struct {
					Physical struct {
						Art struct {
							URI       string `json:"uri"`
							UriBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "mcpx" {
		t.Fatalf("bad envelope: %+v", doc)
	}
	run := doc.Runs[0]
	if len(run.Tool.Driver.Rules) != len(Rules) {
		t.Fatalf("rules = %d, want %d", len(run.Tool.Driver.Rules), len(Rules))
	}
	for _, ru := range run.Tool.Driver.Rules {
		if ru.ID == "" || ru.Short.Text == "" || ru.Help.Text == "" || ru.Help.Markdown == "" || ru.Props.Score == "" {
			t.Errorf("rule %s missing fields: %+v", ru.ID, ru)
		}
		if !strings.HasPrefix(ru.HelpURI, "https://") || !strings.Contains(ru.HelpURI, "#"+strings.ToLower(ru.ID)+"-") {
			t.Errorf("rule %s helpUri = %q", ru.ID, ru.HelpURI)
		}
	}
	valid := map[string]bool{"error": true, "warning": true, "note": true}
	for _, res := range run.Results {
		if !valid[res.Level] || res.Message.Text == "" || len(res.Locations) == 0 {
			t.Errorf("bad result %+v", res)
		}
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex %d does not match %s", res.RuleIndex, res.RuleID)
		}
	}
	a, b, c := run.Results[0].Locations[0].Physical, run.Results[1].Locations[0].Physical, run.Results[2].Locations[0].Physical
	if a.Art.URI != ".mcp.json" || a.Art.UriBaseID != "%SRCROOT%" || a.Region == nil || a.Region.StartLine != 7 {
		t.Errorf("in-repo finding: %+v", a)
	}
	if b.Art.URI != "file:///home/u/.cursor/mcp.json" || b.Art.UriBaseID != "" || b.Region != nil {
		t.Errorf("out-of-repo finding: %+v", b)
	}
	if c.Region == nil || c.Region.StartLine != 12 {
		t.Errorf("third finding: %+v", c)
	}
}

func TestSARIFEmptyReportHasResultsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := (&Report{}).WriteSARIFRoot(&buf, "/repo"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"results": []`) {
		t.Errorf("results must be [] not null:\n%.200s", buf.String())
	}
}

func TestSarifArtifactEscapesAndRejectsParent(t *testing.T) {
	if got := sarifArtifact("/repo/my dir/mcp.json", "/repo")["uri"]; got != "my%20dir/mcp.json" {
		t.Errorf("uri = %q", got)
	}
	if got := sarifArtifact("/repo-other/mcp.json", "/repo"); got["uriBaseId"] != "" {
		t.Errorf("sibling dir treated as inside root: %v", got)
	}
}

func TestKeyLines(t *testing.T) {
	data := []byte("{\n  // \"a\": comment\n  /* multi\n line */\n  \"mcpServers\": {\n    \"url\": \"http://x//y\",\n    \"a\": {},\n    \"b\": {\"a\": 1}\n  }\n}\n")
	m := keyLines(data)
	for _, tc := range []struct {
		path []string
		want int
	}{
		{[]string{"mcpServers"}, 5},
		{[]string{"mcpServers", "a"}, 7},
		{[]string{"mcpServers", "b"}, 8},
		{[]string{"mcpServers", "b", "a"}, 8},
		{[]string{"a"}, 0}, // only a comment mentions it at the top level
		{[]string{"mcpServers", "missing"}, 0},
	} {
		if got := m.line(tc.path...); got != tc.want {
			t.Errorf("line(%v) = %d, want %d", tc.path, got, tc.want)
		}
	}
}

func TestParseClientConfigLineIsUnambiguousOrOmitted(t *testing.T) {
	lines := func(cfg string) map[string]int {
		t.Helper()
		got, err := ParseClientConfig([]byte(cfg), ".mcp.json", "Claude Code")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, s := range got {
			m[s.Name] = s.Line
		}
		return m
	}
	// A name that also appears earlier as a nested key (env.b) must not
	// take that earlier line.
	nested := lines("{\n \"mcpServers\": {\n  \"a\": {\"command\": \"x\", \"env\": {\"b\": \"1\"}},\n  \"b\": {\"command\": \"y\"}\n }\n}")
	if nested["a"] != 3 || nested["b"] != 4 {
		t.Errorf("nested key confusion: %v", nested)
	}
	// Duplicate server names: the line is ambiguous, so it is omitted.
	dup := lines("{\n \"mcpServers\": {\n  \"a\": {\"command\": \"x\"},\n  \"a\": {\"command\": \"y\"}\n }\n}")
	if dup["a"] != 0 {
		t.Errorf("duplicate name got line %d, want none", dup["a"])
	}
	// Claude Code per-project servers, and the same name at top level.
	proj := lines("{\n \"mcpServers\": {\n  \"s\": {\"command\": \"x\"}\n },\n \"projects\": {\n  \"/p/one\": {\n   \"mcpServers\": {\n    \"s\": {\"command\": \"y\"}\n   }\n  }\n }\n}")
	if proj["s"] != 3 || proj["one/s"] != 8 {
		t.Errorf("projects: %v", proj)
	}
	// VS Code settings: mcp.servers.
	vs := lines("{\n \"mcp\": {\n  \"servers\": {\n   \"v\": {\"command\": \"x\"}\n  }\n }\n}")
	if vs["v"] != 4 {
		t.Errorf("mcp.servers: %v", vs)
	}
}

func TestParseClientConfigRecordsLine(t *testing.T) {
	data := []byte("{\n  \"mcpServers\": {\n    \"one\": {\"command\": \"x\"},\n    \"two\": {\"url\": \"https://x\"}\n  }\n}")
	got, err := ParseClientConfig(data, ".mcp.json", "Claude Code")
	if err != nil || len(got) != 2 || got[0].Line != 3 || got[1].Line != 4 {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

// docs/scan-rules.md is what every SARIF helpUri points at.
func TestRulesDocCoversEveryRule(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "scan-rules.md"))
	if err != nil {
		t.Fatal(err)
	}

	normalizedDoc := strings.ReplaceAll(string(doc), "\r\n", "\n")

	for _, r := range Rules {
		if !strings.Contains(normalizedDoc, "\n## "+r.ID+" "+r.Name+"\n") {
			t.Errorf("docs/scan-rules.md has no heading %q", "## "+r.ID+" "+r.Name)
		}
	}
}

func TestSARIFFindingWithoutSourceUsesFirstConfig(t *testing.T) {
	r := &Report{
		Configs:  []ConfigFile{{Path: "/repo/.mcp.json"}},
		Findings: []Finding{{RuleID: "MCPX002", Rule: "prompt-injection", Severity: SevHigh, Server: "s", Line: 9, Message: "m"}},
	}
	var buf bytes.Buffer
	if err := r.WriteSARIFRoot(&buf, "/repo"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `"uri": ".mcp.json"`) || strings.Contains(out, `"uri": "mcp"`) || strings.Contains(out, "startLine") {
		t.Errorf("fallback location wrong (no line may be claimed for a guessed file):\n%s", out)
	}
	buf.Reset()
	r.Configs = nil
	if err := r.WriteSARIFRoot(&buf, "/repo"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "physicalLocation") {
		t.Errorf("no known file: physicalLocation must be omitted:\n%s", buf.String())
	}
}
