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

func TestRedactArgsRound3(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"auth token scheme", []string{"--header", "Authorization: Token SECRETA9"}, []string{"--header", "Authorization: REDACTED"}},
		{"auth BEARER", []string{"-H", "Authorization: BEARER S"}, []string{"-H", "Authorization: REDACTED"}},
		{"auth two spaces", []string{"-H", "Authorization: Bearer  S"}, []string{"-H", "Authorization: REDACTED"}},
		{"auth digest", []string{"-H", `Authorization: Digest username="a", response="S"`}, []string{"-H", "Authorization: REDACTED"}},
		{"auth oauth", []string{"-H", "Authorization: OAuth S"}, []string{"-H", "Authorization: REDACTED"}},
		{"proxy auth", []string{"-H", "Proxy-Authorization: Basic S"}, []string{"-H", "Proxy-Authorization: REDACTED"}},
		{"glued -H", []string{"-HAuthorization: Bearer S"}, []string{"-HAuthorization: REDACTED"}},
		{"cookie multi", []string{"-H", "Cookie: a=b; session=SECRETK21"}, []string{"-H", "Cookie: REDACTED"}},
		{"auth flag scheme", []string{"--auth", "Bearer", "SECRETAF"}, []string{"--auth", "REDACTED", "REDACTED"}},
		{"json comma in value", []string{`{"token":"a,SECRETD12"}`}, []string{`{"token":"REDACTED"}`}},
		{"json semicolon", []string{`{"token":"a;S"}`}, []string{`{"token":"REDACTED"}`}},
		{"json amp", []string{`{"token":"a&S"}`}, []string{`{"token":"REDACTED"}`}},
		{"json bracket", []string{`{"token":"a]S"}`}, []string{`{"token":"REDACTED"}`}},
		{"json array", []string{`{"token":["S1","S2"],"n":1}`}, []string{`{"token":"REDACTED","n":1}`}},
		{"json object", []string{`{"token":{"v":"S"},"n":1}`}, []string{`{"token":"REDACTED","n":1}`}},
		{"json escaped quote", []string{`{"token":"a\"S","n":1}`}, []string{`{"token":"REDACTED","n":1}`}},
		{"whole flag with separator", []string{"--password=ab;S"}, []string{"--password=REDACTED"}},
		{"whole flag with amp", []string{"--password=ab&S"}, []string{"--password=REDACTED"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := redactArgs(c.in)
			if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
				t.Errorf("redactArgs(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(redactArgs([]string{`{"token":["S1","S2"],"n":1}`})[0]), &v); err != nil {
		t.Errorf("array value left invalid JSON: %v", err)
	}
}

func TestRedactErrorKeepsShortValuesReadable(t *testing.T) {
	s := Server{Transport: "stdio", Command: "sh", Args: []string{"-c", "exit 1", "--api-key", "a"}}
	in := "initialize: backend process exited before replying"
	if got := s.redactError(in); got != in {
		t.Errorf("error text corrupted: %q", got)
	}
	// A longer value is still scrubbed.
	s.Args[3] = "SECRETLONGVALUE"
	if got := s.redactError("echo SECRETLONGVALUE"); strings.Contains(got, "SECRETLONG") {
		t.Errorf("long value not scrubbed: %q", got)
	}
}

func TestRedactErrorCoversCommandEnvHeadersAndChildText(t *testing.T) {
	s := Server{
		Transport: "stdio", Command: "env TOKEN=SECRETCMD2 node",
		Env:     map[string]string{"MYTOKEN": "SECRETN3", "LOG": "debug"},
		Headers: map[string]string{"Authorization": "Bearer SECRETN8"},
	}
	for _, in := range []string{
		`start "env TOKEN=SECRETCMD2 node": boom`,
		"initialize: x (server said: env: SECRETN3)",
		"x (server said: Authorization: Bearer SECRETN4 token=SECRETN5)",
		"x (server wrote non-JSON to stdout: {bad token=SECRETN6)",
		"HTTP 400: sent Bearer SECRETN8",
	} {
		got := s.redactError(in)
		if strings.Contains(got, "SECRET") {
			t.Errorf("redactError(%q) leaks: %q", in, got)
		}
	}
	if got := s.redactError("log is debug"); got != "log is debug" {
		t.Errorf("non-secret env value scrubbed: %q", got)
	}
}

func TestChildOutputIsRedactedEndToEnd(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "mcp.json")
	body := `{"mcpServers":{"a":{"command":"sh","args":["-c","echo \"argv: $@ env: $MYTOKEN\" >&2; echo '{bad Authorization: Bearer SECRETN6'; exit 1","sh","--token=SECRETN1","--password","SECRETN2"],"env":{"MYTOKEN":"SECRETN3"}}}}`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var childOut bytes.Buffer
	rep, err := Run(ctx, Options{Paths: []string{cfg}, Timeout: 20 * time.Second, ChildStderr: &childOut})
	if err != nil {
		t.Fatal(err)
	}
	var text, js bytes.Buffer
	rep.WriteText(&text, TextOptions{Verbose: true})
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for label, out := range map[string]string{"error": rep.Servers[0].Error, "text": text.String(), "json": js.String(), "-v child output": childOut.String()} {
		if strings.Contains(out, "SECRET") {
			t.Errorf("%s leaks:\n%s", label, out)
		}
	}
	if !strings.Contains(childOut.String(), "argv:") {
		t.Errorf("-v should still show the child line: %q", childOut.String())
	}
}

func TestRedactErrorShortValueRules(t *testing.T) {
	s := Server{Transport: "stdio", Command: "sh", Args: []string{"--api-key", "abcdef", "--password", "ab"}}
	// A 6-letter secret is replaced as a whole word only; 2 letters are left alone.
	got := s.redactError("xabcdefx abcdef ab")
	if got != "xabcdefx REDACTED ab" {
		t.Errorf("short value rules: got %q", got)
	}
}

func TestRedactErrorMasksCommandUserinfo(t *testing.T) {
	s := Server{Transport: "stdio", Command: "run user:SECRETCMD3@host"}
	if got := s.redactError(`start "run user:SECRETCMD3@host": boom`); strings.Contains(got, "SECRETCMD3") {
		t.Errorf("command echo leaks: %q", got)
	}
}

func TestUserFlagOnlyForHTTPTools(t *testing.T) {
	cases := []struct {
		name, cmd string
		in, want  []string
	}{
		{"docker -u uid:gid", "docker", []string{"run", "-u", "1000:1000", "img"}, []string{"run", "-u", "1000:1000", "img"}},
		{"docker --user root:root", "docker", []string{"run", "--user", "root:root", "img"}, []string{"run", "--user", "root:root", "img"}},
		{"podman path", "/usr/bin/podman", []string{"run", "-u", "www-data:www-data"}, []string{"run", "-u", "www-data:www-data"}},
		{"docker --user=", "docker", []string{"--user=1000:1000"}, []string{"--user=1000:1000"}},
		{"no command", "", []string{"-u", "1000:1000"}, []string{"-u", "1000:1000"}},
		{"curl -u", "curl", []string{"-u", "user:S", "https://h/x"}, []string{"-u", "user:REDACTED", "https://h/x"}},
		{"curl path --user", "/usr/bin/curl", []string{"--user", "user:S"}, []string{"--user", "user:REDACTED"}},
		{"wget --user=", "wget", []string{"--user=user:S"}, []string{"--user=user:REDACTED"}},
		{"http -u", "http", []string{"-u", "user:S"}, []string{"-u", "user:REDACTED"}},
		{"curl -u without colon", "curl", []string{"-u", "root"}, []string{"-u", "root"}},
		{"proxy-user any command", "docker", []string{"--proxy-user", "u:S"}, []string{"--proxy-user", "u:REDACTED"}},
		{"proxy-user=", "node", []string{"--proxy-user=u:S"}, []string{"--proxy-user=u:REDACTED"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := redactArgsFor(c.cmd, c.in)
			if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
				t.Errorf("redactArgsFor(%q, %q) = %q, want %q", c.cmd, c.in, got, c.want)
			}
		})
	}
}

func TestBareJSONValueStaysValidJSON(t *testing.T) {
	got := redactArgs([]string{`{"token":123,"a":true,"password":null}`})[0]
	var v map[string]any
	if err := json.Unmarshal([]byte(got), &v); err != nil || v["token"] != "REDACTED" || v["password"] != "REDACTED" {
		t.Errorf("got %q (%v)", got, err)
	}
}
