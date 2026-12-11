package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRedactArgs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"docker -e", []string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN=ghp_abc", "ghcr.io/x/y"}, []string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN=REDACTED", "ghcr.io/x/y"}},
		{"--env", []string{"--env", "API_KEY=abc"}, []string{"--env", "API_KEY=REDACTED"}},
		{"--env=", []string{"--env=DB_PASSWORD=abc"}, []string{"--env=DB_PASSWORD=REDACTED"}},
		{"glued -e", []string{"-eTOKEN=abc"}, []string{"-eTOKEN=REDACTED"}},
		{"bare NAME=VALUE", []string{"AWS_SECRET_ACCESS_KEY=abc"}, []string{"AWS_SECRET_ACCESS_KEY=REDACTED"}},
		{"lowercase name", []string{"-e", "my_token=abc"}, []string{"-e", "my_token=REDACTED"}},
		{"camelCase name", []string{"--apiKey=abc"}, []string{"--apiKey=REDACTED"}},
		{"--token VALUE", []string{"--token", "abc", "serve"}, []string{"--token", "REDACTED", "serve"}},
		{"--api-key=VALUE", []string{"--api-key=abc"}, []string{"--api-key=REDACTED"}},
		{"--password VALUE", []string{"--password", "hunter2"}, []string{"--password", "REDACTED"}},
		{"-p style long upper", []string{"--PASSWD=x"}, []string{"--PASSWD=REDACTED"}},
		{"header arg", []string{"--header", "Authorization: Bearer abc"}, []string{"--header", "Authorization: REDACTED"}},
		{"header arg no space", []string{"--header=X-Api-Key:abc"}, []string{"--header=X-Api-Key:REDACTED"}},
		{"url arg userinfo", []string{"--index-url", "https://user:tok@pypi.example/simple"}, []string{"--index-url", "https://user:REDACTED@pypi.example/simple"}},
		{"url arg query", []string{"mcp-remote", "https://h.example/sse?key=abc&x=1"}, []string{"mcp-remote", "https://h.example/sse?key=REDACTED&x=REDACTED"}},
		{"url in flag=", []string{"--index-url=https://u:p@h/simple"}, []string{"--index-url=https://u:REDACTED@h/simple"}},
		// false positives: these must stay readable
		{"plain", []string{"-y", "@modelcontextprotocol/server-filesystem", "/home/me/docs"}, []string{"-y", "@modelcontextprotocol/server-filesystem", "/home/me/docs"}},
		{"key file path", []string{"--key-file", "/etc/k.pem"}, []string{"--key-file", "/etc/k.pem"}},
		{"keyboard", []string{"--keyboard=us"}, []string{"--keyboard=us"}},
		{"no-auth bool", []string{"--no-auth", "serve"}, []string{"--no-auth", "serve"}},
		{"non secret env", []string{"-e", "LOG_LEVEL=debug"}, []string{"-e", "LOG_LEVEL=debug"}},
		{"env name only", []string{"-e", "GITHUB_TOKEN"}, []string{"-e", "GITHUB_TOKEN"}},
		{"flag then flag", []string{"--token", "--verbose"}, []string{"--token", "--verbose"}},
		{"url no secrets", []string{"https://example.com/a/b"}, []string{"https://example.com/a/b"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			orig := append([]string(nil), c.in...)
			got := redactArgs(c.in)
			if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
				t.Errorf("redactArgs(%q) = %q, want %q", c.in, got, c.want)
			}
			if strings.Join(c.in, "\x00") != strings.Join(orig, "\x00") {
				t.Errorf("input slice was modified: %q", c.in)
			}
		})
	}
}

func TestRedactURL(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"query values", "https://h.example/mcp?key=abc&mode=x", "https://h.example/mcp?key=REDACTED&mode=REDACTED"},
		{"userinfo password", "https://user:pw@h.example/p", "https://user:REDACTED@h.example/p"},
		{"userinfo token only", "https://ghp_abc@h.example/p", "https://REDACTED@h.example/p"},
		{"both", "https://u:p@h:8443/a/b?k=v#frag", "https://u:REDACTED@h:8443/a/b?k=REDACTED#REDACTED"},
		{"encoded value", "https://h/p?k=a%2Fb%20c", "https://h/p?k=REDACTED"},
		{"semicolon", "https://h/p?a=1;b=2", "https://h/p?a=REDACTED;b=REDACTED"},
		{"bare param", "https://h/p?abc123", "https://h/p?REDACTED"},
		{"empty value", "https://h/p?k=", "https://h/p?k=REDACTED"},
		{"upper scheme", "HTTPS://u:p@h/", "HTTPS://u:REDACTED@h/"},
		{"clean", "https://h.example:8080/mcp", "https://h.example:8080/mcp"},
		{"at in path", "https://h/a@b", "https://h/a@b"},
		{"at in query", "https://h/p?e=a@b", "https://h/p?e=REDACTED"},
		{"not a url", "just text", "just text"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redactURL(c.in); got != c.want {
				t.Errorf("redactURL(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

const (
	secretArg  = "ghp_SECRETARGVALUE"
	secretURLQ = "SECRETQUERYVALUE"
	secretURLP = "SECRETURLPASSWORD"
)

func leakReport() *Report {
	return &Report{
		Configs: []ConfigFile{{Path: "c.json", Client: "test", Servers: 2}},
		Servers: []ServerResult{
			{Server: Server{Name: "dock", Transport: "stdio", Command: "docker", Args: []string{"run", "-e", "GITHUB_TOKEN=" + secretArg, "img", "--index-url", "https://u:" + secretURLP + "@h/simple"}}, Tools: []string{}},
			{Server: Server{Name: "web", Transport: "http", URL: "https://h.example/mcp?key=" + secretURLQ}, Tools: []string{}},
		},
	}
}

func assertNoLeak(t *testing.T, label, out string) {
	t.Helper()
	for _, s := range []string{secretArg, secretURLQ, secretURLP} {
		if strings.Contains(out, s) {
			t.Errorf("%s leaks %q:\n%s", label, s, out)
		}
	}
}

func TestWriteTextRedactsArgsAndURL(t *testing.T) {
	var b bytes.Buffer
	leakReport().WriteText(&b, TextOptions{})
	out := b.String()
	assertNoLeak(t, "text", out)
	if !strings.Contains(out, "h.example/mcp?key=REDACTED") {
		t.Errorf("text should keep host, path and parameter name:\n%s", out)
	}
	if !strings.Contains(out, "docker run -e GITHUB_TOKEN=REDACTED") {
		t.Errorf("text should keep non-secret args readable:\n%s", out)
	}
}

func TestWriteJSONRedactsArgsAndURL(t *testing.T) {
	r := leakReport()
	var b bytes.Buffer
	if err := r.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	assertNoLeak(t, "json", b.String())
	var got struct {
		Servers []struct {
			Args []string `json:"args"`
			URL  string   `json:"url"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Servers[0].Args[2] != "GITHUB_TOKEN=REDACTED" || got.Servers[1].URL != "https://h.example/mcp?key=REDACTED" {
		t.Errorf("unexpected json servers: %+v", got.Servers)
	}
	// The report itself keeps the real values: other code (and the
	// gateway config) still needs them.
	if r.Servers[0].Args[2] != "GITHUB_TOKEN="+secretArg {
		t.Errorf("WriteJSON modified the report: %q", r.Servers[0].Args)
	}
}

func TestSARIFCarriesNoServerArgsOrURL(t *testing.T) {
	r := leakReport()
	var b bytes.Buffer
	if err := r.WriteSARIFRoot(&b, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	assertNoLeak(t, "sarif", b.String())
}

func TestBaselineTargetIsRedacted(t *testing.T) {
	r := leakReport()
	path := t.TempDir() + "/bl.json"
	if _, _, err := applyBaseline(path, r.Servers, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	assertNoLeak(t, "baseline", string(data))
}

// The docs make two claims about scan output; this pins their wording.
func TestScanDocsStateStartingAndMasking(t *testing.T) {
	data, err := os.ReadFile("../../docs/scanning.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(data)), " ")
	for _, want := range []string{
		"`mcpx scan` starts every stdio server it lists",
		"Server arguments, URLs and the command are masked in the text and JSON output",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/scanning.md is missing: %q", want)
		}
	}
}

// Documented: --emit-config writes a working config, so it keeps the real
// args and URL (secret env and header values are still not copied).
func TestEmitConfigKeepsArgsAsWritten(t *testing.T) {
	var b bytes.Buffer
	leakReport().WriteGatewayConfig(&b)
	out := b.String()
	for _, want := range []string{"GITHUB_TOKEN=" + secretArg, "key=" + secretURLQ} {
		if !strings.Contains(out, want) {
			t.Errorf("emit-config should keep %q:\n%s", want, out)
		}
	}
}
