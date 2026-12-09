package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stdioServer(cmd string, args ...string) Server {
	return Server{Name: "s", Transport: "stdio", Command: cmd, Args: args}
}

func TestUnpinnedPackage(t *testing.T) {
	cases := []struct {
		name string
		s    Server
		want string // expected Evidence, "" for no finding
	}{
		{"npx bare", stdioServer("npx", "some-mcp-server"), "some-mcp-server"},
		{"npx -y", stdioServer("npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"), "@modelcontextprotocol/server-filesystem"},
		{"npx --yes", stdioServer("npx", "--yes", "some-mcp-server@latest"), "some-mcp-server@latest"},
		{"npx range", stdioServer("npx", "-y", "some-mcp-server@^1"), "some-mcp-server@^1"},
		{"npx scoped range", stdioServer("npx", "@scope/server@~2.1.0"), "@scope/server@~2.1.0"},
		{"npx pinned", stdioServer("npx", "-y", "some-mcp-server@1.2.3"), ""},
		{"npx scoped pinned", stdioServer("npx", "-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/data"), ""},
		{"npx prerelease pinned", stdioServer("npx", "@scope/server@1.0.0-rc.1"), ""},
		{"npx -p package", stdioServer("npx", "-p", "some-pkg", "some-bin"), "some-pkg"},
		{"npx --package= pinned", stdioServer("npx", "--package=some-pkg@3.0.1", "some-bin"), ""},
		{"npx full path", stdioServer("/usr/local/bin/npx", "-y", "srv"), "srv"},
		{"npx.cmd via cmd /c", stdioServer("cmd", "/c", "npx.cmd", "-y", "srv"), "srv"},
		{"bunx", stdioServer("bunx", "srv"), "srv"},
		{"pnpm dlx", stdioServer("pnpm", "dlx", "srv"), "srv"},
		{"yarn dlx pinned", stdioServer("yarn", "dlx", "srv@0.4.0"), ""},
		{"pnpm without dlx", stdioServer("pnpm", "start"), ""},
		{"uvx bare", stdioServer("uvx", "mcp-server-fetch"), "mcp-server-fetch"},
		{"uvx @latest", stdioServer("uvx", "mcp-server-fetch@latest"), "mcp-server-fetch@latest"},
		{"uvx pinned ==", stdioServer("uvx", "mcp-server-fetch==2025.4.7"), ""},
		{"uvx pinned extras", stdioServer("uvx", "mcp-server[cli]==1.2.0"), ""},
		{"uvx range", stdioServer("uvx", "mcp-server-fetch>=1.0"), "mcp-server-fetch>=1.0"},
		{"uvx --from unpinned", stdioServer("uvx", "--from", "mcp-tools", "fetch"), "mcp-tools"},
		{"uvx --from pinned", stdioServer("uvx", "--from", "mcp-tools==1.2.3", "fetch"), ""},
		{"uvx --python before package", stdioServer("uvx", "--python", "3.12", "srv"), "srv"},
		{"uv tool run", stdioServer("uv", "tool", "run", "srv"), "srv"},
		{"uv run is not a launcher", stdioServer("uv", "run", "server.py"), ""},
		{"pipx run", stdioServer("pipx", "run", "srv"), "srv"},
		{"pipx run pinned", stdioServer("pipx", "run", "srv==0.9.1"), ""},
		{"docker no tag", stdioServer("docker", "run", "--rm", "-i", "mcp/fetch"), "mcp/fetch"},
		{"docker latest", stdioServer("docker", "run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/org/mcp:latest"), "ghcr.io/org/mcp:latest"},
		{"docker tag", stdioServer("docker", "run", "--rm", "-i", "mcp/fetch:1.4.2"), ""},
		{"docker digest", stdioServer("docker", "run", "-i", "mcp/fetch@sha256:"+strings.Repeat("a", 64)), ""},
		{"docker registry port no tag", stdioServer("docker", "run", "-i", "localhost:5000/mcp/fetch"), "localhost:5000/mcp/fetch"},
		{"docker --name value skipped", stdioServer("docker", "run", "--name", "fetch", "-i", "mcp/fetch:2"), ""},
		{"local path", stdioServer("npx", "./server"), ""},
		{"absolute path", stdioServer("uvx", "--from", "/opt/tools/srv", "srv"), ""},
		{"windows path", stdioServer("npx", `C:\mcp\server`), ""},
		{"file: spec", stdioServer("npx", "file:../server"), ""},
		{"git spec out of scope", stdioServer("npx", "github:org/server"), ""},
		{"plain node", stdioServer("node", "server.js"), ""},
		// value flags found in review: their values are not the package
		{"docker --memory-swap", stdioServer("docker", "run", "--rm", "-i", "--memory-swap", "512m", "img:1.0"), ""},
		{"docker --link", stdioServer("docker", "run", "-i", "--link", "db:db", "acme/img"), "acme/img"},
		{"docker --sysctl", stdioServer("docker", "run", "--sysctl", "net.x=1", "acme/img"), "acme/img"},
		{"docker --volumes-from", stdioServer("docker", "run", "--volumes-from", "data", "acme/img"), "acme/img"},
		{"docker --expose", stdioServer("docker", "run", "--expose", "80", "acme/img"), "acme/img"},
		{"docker --pids-limit", stdioServer("docker", "run", "--pids-limit", "10", "acme/img"), "acme/img"},
		{"docker --cpu-shares", stdioServer("docker", "run", "--cpu-shares", "2", "acme/img"), "acme/img"},
		{"docker bundled -ie value", stdioServer("docker", "run", "-ie", "TOKEN=s3cret", "acme/img:1.0"), ""},
		{"docker bundled -itv value", stdioServer("docker", "run", "-itv", "/a:/b", "acme/img"), "acme/img"},
		{"docker attached -eKEY=v", stdioServer("docker", "run", "-i", "-eTOKEN=s3cret", "acme/img"), "acme/img"},
		{"npx --prefix", stdioServer("npx", "--prefix", "/tmp", "pkg"), "pkg"},
		{"npx --loglevel", stdioServer("npx", "--loglevel", "silent", "pkg"), "pkg"},
		{"npx github shorthand", stdioServer("npx", "-y", "user/repo"), ""},
		{"npx templated version", stdioServer("npx", "pkg@${VER}"), "pkg@${VER}"},
		{"uvx -i", stdioServer("uvx", "-i", "https://host/simple", "pkg"), "pkg"},
		{"uvx --keyring-provider", stdioServer("uvx", "--keyring-provider", "subprocess", "srv==1.0.0"), ""},
		{"uvx --refresh-package", stdioServer("uvx", "--refresh-package", "x", "pkg"), "pkg"},
		{"uvx name@version", stdioServer("uvx", "pkg@1.2.3"), ""},
		{"unknown flag value is not echoed", stdioServer("docker", "run", "--made-up-flag", "TOKEN=s3cret", "acme/img"), ""},
		{"npx --otp", stdioServer("npx", "--otp", "123456", "pkg@1.2.3"), ""},
		{"podman --secret", stdioServer("podman", "run", "--secret", "mytoken", "img:1.0"), ""},
		{"podman --pod", stdioServer("podman", "run", "--pod", "mypod", "img:1.0"), ""},
		{"docker variable tag", stdioServer("docker", "run", "-i", "mcp/x:${TAG}"), "mcp/x:${TAG}"},
		{"docker variable tag with default", stdioServer("docker", "run", "-i", "mcp/x:${TAG:-latest}"), "mcp/x:${TAG:-latest}"},
		{"docker bare variable tag", stdioServer("docker", "run", "-i", "mcp/x:$TAG"), "mcp/x:$TAG"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzeServer(tc.s)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no finding, got %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want 1 finding, got %+v", got)
			}
			f := got[0]
			if f.RuleID != "MCPX014" || f.Rule != "unpinned-package" || f.Severity != SevMedium {
				t.Errorf("wrong rule: %+v", f)
			}
			if f.Tool != "" || f.Location != "config.args" || f.Evidence != tc.want {
				t.Errorf("got tool=%q loc=%q evidence=%q, want evidence %q", f.Tool, f.Location, f.Evidence, tc.want)
			}
		})
	}
}

func TestInsecureTransport(t *testing.T) {
	cases := []struct {
		name    string
		url     string
		headers map[string]string
		want    Severity // 0 means no finding
	}{
		{"plain http", "http://notes.internal:9000/mcp", nil, SevMedium},
		{"plain http with headers", "http://notes.internal:9000/mcp", map[string]string{"Authorization": "Bearer s3cr3t"}, SevHigh},
		{"https", "https://mcp.example.com/mcp", map[string]string{"Authorization": "x"}, 0},
		{"localhost", "http://localhost:8080/mcp", map[string]string{"Authorization": "x"}, 0},
		{"127.0.0.0/8", "http://127.0.0.2:8080/mcp", nil, 0},
		{"ipv6 loopback", "http://[::1]:8080/mcp", nil, 0},
		{"uppercase scheme", "HTTP://mcp.example.com/mcp", nil, SevMedium},
		{"private address is still the network", "http://10.0.0.5/mcp", nil, SevMedium},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := AnalyzeServer(Server{Name: "notes", Transport: "http", URL: tc.url, Headers: tc.headers})
			if tc.want == 0 {
				if len(got) != 0 {
					t.Fatalf("want no finding, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].RuleID != "MCPX015" || got[0].Severity != tc.want || got[0].Location != "config.url" || got[0].Tool != "" {
				t.Fatalf("want one MCPX015 %v at config.url, got %+v", tc.want, got)
			}
		})
	}
}

func TestConfigFindingsNeverLeakSecrets(t *testing.T) {
	secrets := []string{"Bearer s3cr3t-header", "envs3cr3t", "urlpass", "q-token-value", "PATHTOKEN", "SEMITOKEN", "/sse"}
	servers := []Server{
		{Name: "pathtoken", Transport: "http", URL: "http://h.example.com/mcp/sk-PATHTOKEN/sse;token=SEMITOKEN"},
		{Name: "remote", Transport: "http", URL: "http://user:urlpass@mcp.example.com/mcp?token=q-token-value",
			Headers: map[string]string{"Authorization": "Bearer s3cr3t-header"}},
		{Name: "local", Transport: "stdio", Command: "npx", Args: []string{"-y", "srv"},
			Env: map[string]string{"API_KEY": "envs3cr3t"}},
		{Name: "docker", Transport: "stdio", Command: "docker", Args: []string{"run", "-ie", "TOKEN=envs3cr3t", "acme/img"}},
	}
	var all []Finding
	for _, s := range servers {
		all = append(all, AnalyzeServer(s)...)
	}
	if len(all) != 4 {
		t.Fatalf("want 4 findings, got %+v", all)
	}
	raw, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("finding leaks %q: %s", secret, raw)
		}
	}
}

func TestAnalyzeRunsConfigRulesForFailedAndSkippedServers(t *testing.T) {
	results := []ServerResult{
		{Server: Server{Name: "broken", Transport: "stdio", Command: "npx", Args: []string{"-y", "srv"}, Source: "/repo/.mcp.json", Line: 4}, Error: "exit status 1"},
		{Server: Server{Name: "skipped", Transport: "http", URL: "http://api.example.com/openapi.json", Skip: "openapi backends are generated by mcpx from a spec you control"}},
	}
	var ids []string
	for _, f := range Analyze(results) {
		ids = append(ids, f.Server+":"+f.RuleID)
		if f.Server == "broken" && (f.Source != "/repo/.mcp.json" || f.Line != 4) {
			t.Errorf("finding lost its config location: %+v", f)
		}
	}
	if got := strings.Join(ids, ","); got != "broken:MCPX014,skipped:MCPX015" {
		t.Fatalf("got %s", got)
	}
}

func TestOpenAPIEntryKeepsHeadersForInsecureTransport(t *testing.T) {
	dir := t.TempDir()
	spec, err := os.ReadFile(filepath.Join("..", "..", "examples", "openapi", "notes.openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.openapi.yaml"), spec, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := `servers:
  - name: notes
    transport: openapi
    url: http://notes.internal:3002
    headers:
      Authorization: "Bearer s3cr3t-openapi"
    openapi:
      spec: notes.openapi.yaml
`
	path := filepath.Join(dir, "mcpx.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	servers, err := loadMCPXConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0].Skip == "" {
		t.Fatalf("want one skipped openapi server, got %+v", servers)
	}
	got := AnalyzeServer(servers[0])
	if len(got) != 1 || got[0].RuleID != "MCPX015" || got[0].Severity != SevHigh {
		t.Fatalf("want one high MCPX015, got %+v", got)
	}
	if strings.Contains(got[0].Message+got[0].Evidence, "s3cr3t-openapi") {
		t.Fatalf("finding leaks the header value: %+v", got[0])
	}
}
