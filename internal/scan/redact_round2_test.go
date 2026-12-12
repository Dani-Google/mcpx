package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 2: shapes found by the PR review. Each want is the full output.
func TestRedactArgsRound2(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"json token not first", []string{"--config", `{"user":"a","token":"SECRET1"}`}, []string{"--config", `{"user":"a","token":"REDACTED"}`}},
		{"json apiKey", []string{"--config", `{"url":"http://h","apiKey":"SECRET2"}`}, []string{"--config", `{"url":"http://h","apiKey":"REDACTED"}`}},
		{"json shape kept", []string{`{"token":"S"}`}, []string{`{"token":"REDACTED"}`}},
		{"json bearer header", []string{"--headers", `{"Authorization":"Bearer SECRET63"}`}, []string{"--headers", `{"Authorization":"REDACTED"}`}},
		{"env with two pairs", []string{"--env", "A=1 TOKEN=SECRET5"}, []string{"--env", "A=1 TOKEN=REDACTED"}},
		{"query-like flag value", []string{"--config=a=1&token=S"}, []string{"--config=a=1&token=REDACTED"}},
		{"connection string", []string{"Server=h;Password=S;"}, []string{"Server=h;Password=REDACTED;"}},
		{"connection string flag", []string{"--connection-string=Server=h;Password=SECRET61;"}, []string{"--connection-string=Server=h;Password=REDACTED;"}},
		{"command prefix env", []string{"TOKEN=SECRET65 node"}, []string{"TOKEN=REDACTED node"}},
		{"accesstoken", []string{"--accesstoken=S"}, []string{"--accesstoken=REDACTED"}},
		{"clientsecret", []string{"--clientsecret=S"}, []string{"--clientsecret=REDACTED"}},
		{"bearertoken", []string{"--bearertoken=S"}, []string{"--bearertoken=REDACTED"}},
		{"jwt", []string{"--jwt=S"}, []string{"--jwt=REDACTED"}},
		{"pw", []string{"--pw=S"}, []string{"--pw=REDACTED"}},
		{"pass sep", []string{"--pass", "S"}, []string{"--pass", "REDACTED"}},
		{"GITHUBTOKEN", []string{"GITHUBTOKEN=S"}, []string{"GITHUBTOKEN=REDACTED"}},
		{"APIKEY8", []string{"APIKEY8=S"}, []string{"APIKEY8=REDACTED"}},
		{"dsn no scheme", []string{"--dsn", "user:S@tcp(host)/db"}, []string{"--dsn", "user:REDACTED@tcp(host)/db"}},
		{"slashes userinfo", []string{"//user:S@host/x"}, []string{"//user:REDACTED@host/x"}},
		{"bare userinfo", []string{"user:S@host"}, []string{"user:REDACTED@host"}},
		{"password with url value", []string{"--password=pa://SECRET3"}, []string{"--password=REDACTED"}},
		{"email stays", []string{"--author=me@example.com"}, []string{"--author=me@example.com"}},
		{"git ssh stays", []string{"git@github.com:org/repo.git"}, []string{"git@github.com:org/repo.git"}},
		{"max-tokens stays", []string{"--max-tokens", "100"}, []string{"--max-tokens", "100"}},
		{"tokens per minute stays", []string{"--tokens-per-minute=5"}, []string{"--tokens-per-minute=5"}},
		{"tokenfile stays", []string{"--tokenfile=/x"}, []string{"--tokenfile=/x"}},
		{"token-file stays", []string{"--token-file", "/p"}, []string{"--token-file", "/p"}},
		{"monkey stays", []string{"--monkey=x"}, []string{"--monkey=x"}},
		{"AWS key id stays", []string{"AWS_ACCESS_KEY_ID=AKIA"}, []string{"AWS_ACCESS_KEY_ID=AKIA"}},
		{"docker port stays", []string{"-p", "8080:80"}, []string{"-p", "8080:80"}},
		{"time stays", []string{"--at=12:30"}, []string{"--at=12:30"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := redactArgs(c.in)
			if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
				t.Errorf("redactArgs(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestRedactedJSONArgKeepsValidJSON(t *testing.T) {
	got := redactArgs([]string{`{"user":"a","token":"S","n":1}`})[0]
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil || v["token"] != "REDACTED" {
		t.Errorf("not valid redacted JSON: %q (%v)", got, err)
	}
}

func TestCommandIsRedacted(t *testing.T) {
	s := Server{Name: "c", Transport: "stdio", Command: "env TOKEN=SECRETCMD node", Args: []string{"x"}}
	if got := s.Target(); strings.Contains(got, "SECRETCMD") {
		t.Errorf("Target leaks command secret: %q", got)
	}
	r := &Report{Configs: []ConfigFile{{Path: "c", Client: "t", Servers: 1}}, Servers: []ServerResult{{Server: s, Tools: []string{}}}}
	var b bytes.Buffer
	if err := r.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "SECRETCMD") {
		t.Errorf("JSON leaks command secret:\n%s", b.String())
	}
}

// A failed connection: net/http puts the full URL in the error.
func TestFailedConnectionDoesNotPrintURLQuery(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(cfg, []byte(`{"mcpServers":{"down":{"url":"http://127.0.0.1:1/mcp/tok?key=SECRETQ&x=1"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := Run(ctx, Options{Paths: []string{cfg}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Servers[0].Error == "" {
		t.Fatal("expected a connection error")
	}
	var text, js bytes.Buffer
	rep.WriteText(&text, TextOptions{})
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for label, out := range map[string]string{"text": text.String(), "json": js.String(), "error": rep.Servers[0].Error} {
		if strings.Contains(out, "SECRETQ") {
			t.Errorf("%s leaks the query value:\n%s", label, out)
		}
	}
	if !strings.Contains(rep.Servers[0].Error, "key=REDACTED") {
		t.Errorf("error should keep the parameter name: %q", rep.Servers[0].Error)
	}
}

func TestRedactErrorText(t *testing.T) {
	s := Server{Transport: "stdio", Command: "node", Args: []string{"--token", "SECRETE1", "-e", "API_KEY=SECRETE2"}}
	got := s.redactError(`start "node --token SECRETE1 -e API_KEY=SECRETE2": boom; see https://h/p?k=SECRETE3`)
	for _, x := range []string{"SECRETE1", "SECRETE2", "SECRETE3"} {
		if strings.Contains(got, x) {
			t.Errorf("redactError leaks %s: %q", x, got)
		}
	}
	if !strings.Contains(got, "boom") {
		t.Errorf("redactError dropped the message: %q", got)
	}
}

func TestBaselineRewritesOldRawTarget(t *testing.T) {
	r := leakReport()
	path := filepath.Join(t.TempDir(), "bl.json")
	old := `{"version":1,"servers":{"web":{"target":"https://h.example/mcp?key=` + secretURLQ + `","tools":{}}}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := applyBaseline(path, r.Servers[1:], false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), secretURLQ) {
		t.Errorf("old raw target kept:\n%s", data)
	}
}

// Documented limits: what is not masked.
func TestDocumentedLimitsHold(t *testing.T) {
	for _, in := range [][]string{{"--url=https://h/mcp/SECRETPATH/sse"}, {"--token", "-SECRETDASH"}, {"ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"}} {
		if got := strings.Join(redactArgs(in), " "); !strings.Contains(got, "SECRET") && !strings.Contains(got, "ghp_") {
			t.Errorf("documented limit no longer holds for %q (docs must change): %q", in, got)
		}
	}
	data, err := os.ReadFile("../../docs/scanning.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(data)), " ")
	for _, want := range []string{
		"Not masked: a secret in a URL path",
		"a bare positional token",
		"a value that starts with a dash",
		"as a best effort on what the server prints",
		"only when the command is curl, wget, http, https or xh",
		"an existing baseline entry is rewritten",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/scanning.md is missing: %q", want)
		}
	}
}
