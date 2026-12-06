package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// writeFakeMcpx puts an `mcpx` on PATH that records its arguments, prints a
// SARIF stub (unless silent) and exits with code.
func writeFakeMcpx(t *testing.T, code int, silent bool) (binDir, argsFile string) {
	t.Helper()
	binDir = t.TempDir()
	argsFile = filepath.Join(binDir, "args")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\n"
	if !silent {
		body += "echo '{\"version\":\"2.1.0\"}'\n"
	}
	body += "exit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "mcpx"), []byte(body), 0o700); err != nil { //nolint:gosec // test stub must be executable
		t.Fatal(err)
	}
	return binDir, argsFile
}

func TestActionScanScript(t *testing.T) {
	cases := []struct {
		name      string
		code      int
		silent    bool
		paths     string
		baseline  string
		failOn    string
		wantSarif string
		wantArgs  string
	}{
		{"clean", 0, false, ".mcp.json  a.json", "", "", "true", "scan|--format|sarif|--fail-on|high|--|.mcp.json|a.json"},
		{"findings", 1, false, "x.json", "", "medium", "true", "scan|--format|sarif|--fail-on|medium|--|x.json"},
		{"error", 2, true, "x.json", "", "none", "false", "scan|--format|sarif|--fail-on|none|--|x.json"},
		{"baseline", 0, false, "x.json", "bl.json", "high", "true", "scan|--format|sarif|--fail-on|high|--baseline|bl.json|--|x.json"},
		{"no paths means discover", 0, false, "", "", "high", "true", "scan|--format|sarif|--fail-on|high"},
		{"dash path is not a flag", 0, false, "--fail-on=none", "", "high", "true", "scan|--format|sarif|--fail-on|high|--|--fail-on=none"},
		{"glob chars are not expanded", 0, false, "*.json", "", "high", "true", "scan|--format|sarif|--fail-on|high|--|*.json"},
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "action-scan.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin, argsFile := writeFakeMcpx(t, tc.code, tc.silent)
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			cmd := exec.Command("sh", script) //nolint:gosec // fixed repo script
			cmd.Dir = dir
			_ = os.WriteFile(filepath.Join(dir, "a.json"), nil, 0o600) // the glob test must not expand to this
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"),
				"SCAN_PATHS="+tc.paths, "BASELINE="+tc.baseline, "FAIL_ON="+tc.failOn,
				"SARIF_FILE="+filepath.Join(dir, "r.sarif"), "GITHUB_OUTPUT="+out)
			err := cmd.Run()
			got := 0
			if ee, ok := err.(*exec.ExitError); ok {
				got = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if got != tc.code {
				t.Errorf("exit = %d, want %d (script must pass mcpx's code through)", got, tc.code)
			}
			o, _ := os.ReadFile(out) //nolint:gosec // temp file
			if !strings.Contains(string(o), "sarif="+tc.wantSarif+"\n") || !strings.Contains(string(o), "exit-code="+string(rune('0'+tc.code))+"\n") {
				t.Errorf("GITHUB_OUTPUT = %q", o)
			}
			a, _ := os.ReadFile(argsFile) //nolint:gosec // temp file
			if gotArgs := strings.ReplaceAll(strings.TrimSpace(string(a)), "\n", "|"); gotArgs != tc.wantArgs {
				t.Errorf("args = %q, want %q", gotArgs, tc.wantArgs)
			}
		})
	}
}

// TestActionYAML checks action.yml structure and that every third-party
// step is pinned to a full commit SHA. (actionlint only lints workflows;
// CI also runs the action through a workflow so it is exercised for real.)
func TestActionYAML(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var a struct {
		Name   string                    `yaml:"name"`
		Inputs map[string]map[string]any `yaml:"inputs"`
		Runs   struct {
			Using string `yaml:"using"`
			Steps []struct {
				Uses  string `yaml:"uses"`
				Shell string `yaml:"shell"`
				Run   string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	if a.Name == "" || a.Runs.Using != "composite" {
		t.Fatalf("name/using: %q %q", a.Name, a.Runs.Using)
	}
	for _, in := range []string{"paths", "fail-on", "version", "upload-sarif", "baseline"} {
		if a.Inputs[in]["description"] == nil {
			t.Errorf("input %q missing or undocumented", in)
		}
	}
	if a.Inputs["fail-on"]["default"] != "high" {
		t.Errorf("fail-on default = %v, want high (the CLI default)", a.Inputs["fail-on"]["default"])
	}
	sha := regexp.MustCompile(`^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$`)
	uploads := 0
	for _, s := range a.Runs.Steps {
		if s.Uses != "" {
			if !sha.MatchString(s.Uses) {
				t.Errorf("action %q is not pinned to a commit SHA", s.Uses)
			}
			if strings.HasPrefix(s.Uses, "github/codeql-action/upload-sarif@") {
				uploads++
			}
		}
		if s.Run != "" && s.Shell == "" {
			t.Errorf("run step without shell (required in composite actions): %q", s.Run)
		}
		if strings.Contains(s.Run, "${{") {
			t.Errorf("expression interpolated into run script (script injection risk): %q", s.Run)
		}
	}
	if uploads != 1 {
		t.Errorf("want exactly one upload-sarif step, got %d", uploads)
	}
}

func TestActionInstallScriptValidatesVersion(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "action-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		version string
		ok      bool
	}{
		{"", false}, {"latest", false}, {"v0.2", false}, {"0.2.0", false}, {"v0.2.0; rm -rf /", false},
		{"v0.2.0 extra", false}, {"main", false},
		{"v1.0.0\n; echo pwn", false}, {"v1.0.0\n", false}, {"v1.0.0\r", false}, {"\nv1.0.0", false},
		{"v1.2.3..", false}, {"v1.2.3-..", false}, {"v1.2.3-", false}, {"v1.2.3.4", false}, {"v1.2.3-rc..1", false},
	} {
		cmd := exec.Command("sh", script) //nolint:gosec // fixed repo script
		cmd.Env = append(os.Environ(), "MCPX_VERSION_INPUT="+tc.version, "ACTION_PATH="+t.TempDir(), "BIN_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("version %q accepted; output %s", tc.version, out)
		} else if !strings.Contains(string(out), "mcpx action:") {
			t.Errorf("version %q failed for another reason: %s", tc.version, out)
		}
	}
	// Valid forms get past validation: they fail later on the missing
	// install.sh / go module in the empty ACTION_PATH, not on the version.
	for _, v := range []string{"v0.2.0", "v1.10.3-rc.1", "source"} {
		cmd := exec.Command("sh", script) //nolint:gosec // fixed repo script
		cmd.Env = append(os.Environ(), "MCPX_VERSION_INPUT="+v, "ACTION_PATH="+t.TempDir(), "BIN_DIR="+t.TempDir())
		out, _ := cmd.CombinedOutput()
		if strings.Contains(string(out), "invalid version") || strings.Contains(string(out), "is empty") {
			t.Errorf("version %q rejected: %s", v, out)
		}
	}
}

// The README workflow is a copy of examples/ci/mcpx-scan.yml, which CI
// lints with actionlint, so the copy-paste text cannot rot.
func TestREADMEWorkflowMatchesExample(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	ex, err := os.ReadFile(filepath.Join("..", "..", "examples", "ci", "mcpx-scan.yml"))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(readme), "### Scan your MCP configs in CI")
	if i < 0 {
		t.Fatal("README section missing")
	}
	if !strings.Contains(string(readme)[i:], "```yaml\n"+string(ex)+"```") {
		t.Error("README workflow differs from examples/ci/mcpx-scan.yml; copy the file into the README block")
	}
}

// TestPinsPointAtReleasedVersion keeps every default and copyable pin on a
// version that has a dated CHANGELOG heading, so main never points at a tag
// that does not exist yet (the v0.4.0 prep broke installs this way). Date the
// CHANGELOG heading only when the tag is pushed: that is what this checks.
func TestPinsPointAtReleasedVersion(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	released := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}`).FindAllStringSubmatch(read("CHANGELOG.md"), -1) {
		released["v"+m[1]] = true
	}
	if len(released) == 0 {
		t.Fatal("no dated release headings found in CHANGELOG.md")
	}
	pin := regexp.MustCompile(`(?:MCPX_VERSION=|mcpx@|such as |for example |e\.g\. |default: )\x60?(v\d+\.\d+\.\d+)`)
	for _, f := range []string{"action.yml", "install.sh", "scripts/action-install.sh", "README.md", "examples/ci/mcpx-scan.yml"} {
		for _, m := range pin.FindAllStringSubmatch(read(strings.Split(f, "/")...), -1) {
			if v := m[1]; !released[v] {
				t.Errorf("%s mentions %s, which has no dated CHANGELOG release", f, v)
			}
		}
	}
	sec := regexp.MustCompile(`currently (\d+\.\d+)\.x`).FindStringSubmatch(read("SECURITY.md"))
	if sec == nil {
		t.Fatal("SECURITY.md: no 'currently X.Y.x' supported-version row")
	}
	ok := false
	for v := range released {
		ok = ok || strings.HasPrefix(v, "v"+sec[1]+".")
	}
	if !ok {
		t.Errorf("SECURITY.md claims %s.x is released, but CHANGELOG has no dated release in it", sec[1])
	}
}
