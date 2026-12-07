package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/health"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
)

// stdioHelperEnv makes the re-executed test binary act as a stdio MCP server
// ("1") or as a server that exits as soon as it starts ("exit"). TestMain
// (auth_warning_log_test.go) does the switch.
const stdioHelperEnv = "MCPX_TEST_STDIO_HELPER"

// waitLong bounds every wait in these tests. The events waited for take
// milliseconds; the bound only has to end a broken run.
const waitLong = 30 * time.Second

// stdioHelperMain answers every request with its own pid. A tools/call for
// the tool "die" makes it exit without a reply. A tools/call for
// the tool "slow" first creates the file named in arguments.started, then
// waits for the file named in arguments.release before it answers. Requests
// are served concurrently, and the server exits when its stdin closes, even
// with a call still waiting: that is what a typical MCP server does.
func stdioHelperMain() {
	var mu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	reply := func(id json.RawMessage) {
		mu.Lock()
		defer mu.Unlock()
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"pid": os.Getpid()}})
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string `json:"name"`
				Arguments struct {
					Started string `json:"started"`
					Release string `json:"release"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &msg) != nil || msg.ID == nil {
			continue
		}
		if msg.Method == "tools/call" && msg.Params.Name == "die" {
			os.Exit(1)
		}
		if msg.Method == "tools/call" && msg.Params.Name == "slow" {
			go func() {
				_ = os.WriteFile(msg.Params.Arguments.Started, nil, 0o600)
				for {
					if _, err := os.Stat(msg.Params.Arguments.Release); err == nil {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				reply(msg.ID)
			}()
			continue
		}
		reply(msg.ID)
	}
}

// stdioServerYAML is one servers[] entry that runs the helper. extra is
// appended to the entry as further lines (already indented).
func stdioServerYAML(t *testing.T, name, mode, extra string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("  - name: %s\n    transport: stdio\n    command: %q\n    env:\n      %s: %q\n%s",
		name, exe, stdioHelperEnv, mode, extra)
}

const stdioHeader = "listen: 127.0.0.1:8080\nauth:\n  enabled: false\n"

// startStdioGateway loads the config at path through config.Load and builds
// the production handler and reloader on it.
func startStdioGateway(t *testing.T, path, body string) *reloader {
	t.Helper()
	writeConfig(t, path, body)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return newTestReloader(t, cfg)
}

// toolCall sends one tools/call through the live handler.
func toolCall(h http.Handler, server, tool string, args map[string]string) (int, string) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	r := httptest.NewRequest(http.MethodPost, "/mcp/"+server, strings.NewReader(string(body)))
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// replyPid extracts the child's pid from a helper reply.
func replyPid(body string) (int, error) {
	var resp struct {
		Result struct {
			Pid int `json:"pid"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil || resp.Result.Pid == 0 {
		return 0, fmt.Errorf("no pid in reply %q (%v)", body, err)
	}
	return resp.Result.Pid, nil
}

// childPid calls the server and returns the pid of the child that answered.
func childPid(t *testing.T, h http.Handler, server string) int {
	t.Helper()
	code, body := toolCall(h, server, "pid", nil)
	if code != http.StatusOK {
		t.Fatalf("call to %s: status %d, body %s", server, code, body)
	}
	pid, err := replyPid(body)
	if err != nil {
		t.Fatalf("call to %s: %v", server, err)
	}
	return pid
}

type callResult struct {
	code int
	body string
}

// startSlowCall starts a call that the child holds until release is called,
// and returns once the child has the request.
func startSlowCall(t *testing.T, h http.Handler, server string) (done <-chan callResult, release func()) {
	t.Helper()
	dir := t.TempDir()
	started, releaseFile := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	release = func() { _ = os.WriteFile(releaseFile, nil, 0o600) }
	t.Cleanup(release) // never leave a child waiting on a failure path
	ch := make(chan callResult, 1)
	go func() {
		code, body := toolCall(h, server, "slow", map[string]string{"started": started, "release": releaseFile})
		ch <- callResult{code, body}
	}()
	deadline := time.Now().Add(waitLong)
	for {
		if _, err := os.Stat(started); err == nil {
			return ch, release
		}
		select {
		case res := <-ch:
			t.Fatalf("slow call to %s ended before the child got it: %d %s", server, res.code, res.body)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow call to %s never reached the child", server)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func awaitCall(t *testing.T, done <-chan callResult) callResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(waitLong):
		t.Fatal("in-flight call did not finish")
		return callResult{}
	}
}

// healthByName returns what GET /health says about each server.
func healthByName(t *testing.T, h http.Handler) map[string]health.Status {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.Host = "127.0.0.1:8080"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var rep health.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatalf("/health: status %d, body %q: %v", w.Code, w.Body.String(), err)
	}
	out := make(map[string]health.Status, len(rep.Servers))
	for _, s := range rep.Servers {
		out[s.Name] = s
	}
	return out
}

// A reload of a config that did not change keeps every stdio child: the pid
// stays the same, a call in flight during the reload completes on it, and
// calls made while reloads are running all succeed on it (#180).
func TestReloadUnchangedConfigKeepsStdioChild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	body := stdioHeader + "servers:\n" + stdioServerYAML(t, "a", "1", "")
	rl := startStdioGateway(t, path, body)
	h := rl.handler

	pid := childPid(t, h, "a")
	done, release := startSlowCall(t, h, "a")

	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := childPid(t, h, "a"); got != pid {
		t.Errorf("child pid after an unchanged reload = %d, want the same child %d", got, pid)
	}
	release()
	res := awaitCall(t, done)
	if res.code != http.StatusOK {
		t.Fatalf("call in flight during the reload: status %d, body %s", res.code, res.body)
	}
	if got, err := replyPid(res.body); err != nil || got != pid {
		t.Errorf("call in flight during the reload answered by pid %d (%v), want %d", got, err, pid)
	}

	// Calls racing with further reloads: none may fail or meet a new child.
	var stop atomic.Bool
	var calls atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan string, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				code, body := toolCall(h, "a", "pid", nil)
				got, err := replyPid(body)
				if code != http.StatusOK || err != nil || got != pid {
					errs <- fmt.Sprintf("status %d, body %s, want 200 from pid %d", code, body, pid)
					return
				}
				calls.Add(1)
			}
		}()
	}
	for i := 0; i < 10; i++ {
		if err := rl.loadAndApply(path); err != nil {
			t.Errorf("reload %d: %v", i, err)
		}
	}
	// Make sure calls really ran across the reloads.
	deadline := time.Now().Add(waitLong)
	for calls.Load() < 20 && len(errs) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stop.Store(true)
	wg.Wait()
	select {
	case e := <-errs:
		t.Fatalf("call during unchanged reloads: %s", e)
	default:
	}
	if calls.Load() < 20 {
		t.Fatalf("only %d calls ran during the reloads", calls.Load())
	}
}

// A reload that changes one stdio server's entry restarts that child only.
// A call in flight on the unchanged server completes; one in flight on the
// restarted server fails with a 502 when the server exits on stdin close.
func TestReloadRestartsOnlyChangedStdioServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	a := stdioServerYAML(t, "a", "1", "")
	rl := startStdioGateway(t, path, stdioHeader+"servers:\n"+a+stdioServerYAML(t, "b", "1", ""))
	h := rl.handler

	pidA, pidB := childPid(t, h, "a"), childPid(t, h, "b")
	doneA, releaseA := startSlowCall(t, h, "a")
	doneB, _ := startSlowCall(t, h, "b")

	// b gets one more environment variable; a is byte for byte the same.
	writeConfig(t, path, stdioHeader+"servers:\n"+a+stdioServerYAML(t, "b", "1", "      MCPX_TEST_EXTRA: \"x\"\n"))
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}

	if got := childPid(t, h, "a"); got != pidA {
		t.Errorf("unchanged server a: pid %d after the reload, want the same child %d", got, pidA)
	}
	if got := childPid(t, h, "b"); got == pidB {
		t.Errorf("changed server b: still pid %d after the reload, want a new child", got)
	}
	releaseA()
	if res := awaitCall(t, doneA); res.code != http.StatusOK {
		t.Errorf("call in flight on unchanged server a: status %d, body %s", res.code, res.body)
	}
	if res := awaitCall(t, doneB); res.code != http.StatusBadGateway {
		t.Errorf("call in flight on restarted server b: status %d, body %s, want 502", res.code, res.body)
	}
}

// Each spawn setting of a stdio server restarts its child when a reload
// changes it. These are the fields stdio.FromServerConfig reads.
func TestReloadRestartsStdioChildOnEachSpawnSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	entry := ""
	rl := startStdioGateway(t, path, stdioHeader+"servers:\n"+stdioServerYAML(t, "a", "1", entry))
	h := rl.handler
	pid := childPid(t, h, "a")

	// Each step adds one setting to the entry and keeps the earlier ones.
	// The first line continues the env map that stdioServerYAML ends with.
	for _, step := range []struct{ field, yaml string }{
		{"env", "      MCPX_TEST_EXTRA: \"x\"\n"},
		{"args", "    args: [\"one\"]\n"},
		{"workdir", fmt.Sprintf("    workdir: %q\n", t.TempDir())},
		{"request_timeout", "    request_timeout: 20s\n"},
		{"inherit_env", "    inherit_env: false\n"},
		{"env_allow", "    env_allow: [\"MCPX_TEST_ALLOWED\"]\n"},
	} {
		entry += step.yaml
		writeConfig(t, path, stdioHeader+"servers:\n"+stdioServerYAML(t, "a", "1", entry))
		if err := rl.loadAndApply(path); err != nil {
			t.Fatalf("%s: reload: %v", step.field, err)
		}
		got := childPid(t, h, "a")
		if got == pid {
			t.Errorf("%s changed: still pid %d, want a new child", step.field, pid)
		}
		pid = got
	}
}

// A reload that changes only a stdio server's policy keeps its child, and the
// new policy applies to the next request.
func TestReloadPolicyChangeKeepsStdioChild(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	rl := startStdioGateway(t, path, stdioHeader+"servers:\n"+stdioServerYAML(t, "a", "1", ""))
	h := rl.handler

	pid := childPid(t, h, "a")
	if code, body := toolCall(h, "a", "blocked", nil); code != http.StatusOK {
		t.Fatalf("call to the tool before it is denied: status %d, body %s", code, body)
	}
	writeConfig(t, path, stdioHeader+"servers:\n"+stdioServerYAML(t, "a", "1", "    policy:\n      deny_tools: [blocked]\n"))
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if code, body := toolCall(h, "a", "blocked", nil); code != http.StatusForbidden {
		t.Errorf("call to the denied tool after the reload: status %d, body %s, want 403", code, body)
	}
	if got := childPid(t, h, "a"); got != pid {
		t.Errorf("pid %d after a policy-only reload, want the same child %d", got, pid)
	}
}

// The child's reply cap is the larger of limits.max_response_bytes and
// limits.max_tools_list_bytes, and it is part of how a child is run: a reload
// that changes the cap restarts the stdio children, and one that changes a
// limit without moving the cap does not.
func TestReloadRestartsStdioChildWhenReplyLimitChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	servers := "servers:\n" + stdioServerYAML(t, "a", "1", "")
	rl := startStdioGateway(t, path, stdioHeader+servers)
	h := rl.handler

	pid := childPid(t, h, "a")
	writeConfig(t, path, stdioHeader+"limits:\n  max_response_bytes: 1048576\n"+servers)
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	pid2 := childPid(t, h, "a")
	if pid2 == pid {
		t.Errorf("still pid %d after limits.max_response_bytes changed, want a new child", pid)
	}

	// The cap is now the default max_tools_list_bytes (16 MiB), the larger of
	// the two. Raising max_response_bytes below it leaves the cap alone.
	writeConfig(t, path, stdioHeader+"limits:\n  max_response_bytes: 2097152\n"+servers)
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := childPid(t, h, "a"); got != pid2 {
		t.Errorf("pid %d after max_response_bytes moved below the tools-list cap, want the same child %d", got, pid2)
	}

	// max_tools_list_bytes sets the cap when it is the larger of the two.
	writeConfig(t, path, stdioHeader+"limits:\n  max_response_bytes: 1048576\n  max_tools_list_bytes: 33554432\n"+servers)
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := childPid(t, h, "a"); got == pid2 {
		t.Errorf("still pid %d after limits.max_tools_list_bytes changed the cap, want a new child", pid2)
	}
}

// /health tells the truth about stdio servers: one whose command does not
// exist, or that exits at once, is unhealthy after the first call to it, and
// a working one is healthy. This holds at startup, after a reload that
// changes nothing, and after a reload that swaps the commands (#180).
func TestHealthReportsStdioServerState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	missing := func(name string) string {
		return fmt.Sprintf("  - name: %s\n    transport: stdio\n    command: %q\n",
			name, filepath.Join(t.TempDir(), "no-such-server"))
	}
	body := stdioHeader + "servers:\n" + stdioServerYAML(t, "good", "1", "") + missing("bad") + stdioServerYAML(t, "quits", "exit", "")
	rl := startStdioGateway(t, path, body)
	h := rl.handler

	// Nothing has been spawned yet: an idle server counts as healthy.
	for name, s := range healthByName(t, h) {
		if !s.Healthy {
			t.Errorf("%s before any call: unhealthy (%s), want healthy while idle", name, s.Error)
		}
	}

	childPid(t, h, "good")
	for _, name := range []string{"bad", "quits"} {
		if code, body := toolCall(h, name, "pid", nil); code != http.StatusBadGateway {
			t.Fatalf("call to %s: status %d, body %s, want 502", name, code, body)
		}
	}
	check := func(when string, want map[string]bool) {
		t.Helper()
		// The exit of "quits" is recorded by its reader goroutine, so give
		// the report a moment to settle before judging it.
		var got map[string]health.Status
		deadline := time.Now().Add(waitLong)
		for {
			got = healthByName(t, h)
			ok := len(got) == len(want)
			for name, healthy := range want {
				s := got[name]
				ok = ok && s.Healthy == healthy && (healthy || s.Error != "")
			}
			if ok {
				return
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		for name, healthy := range want {
			if s := got[name]; s.Healthy != healthy || (!healthy && s.Error == "") {
				t.Errorf("%s: /health says %s healthy=%v error=%q, want healthy=%v", when, name, s.Healthy, s.Error, healthy)
			}
		}
	}
	check("at startup", map[string]bool{"good": true, "bad": false, "quits": false})
	if s := healthByName(t, h)["bad"]; !strings.Contains(s.Error, "no-such-server") {
		t.Errorf("bad: error %q does not name the command that failed to start", s.Error)
	}

	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	check("after an unchanged reload", map[string]bool{"good": true, "bad": false, "quits": false})

	// Swap: "good" loses its command, "bad" gets a working one.
	writeConfig(t, path, stdioHeader+"servers:\n"+missing("good")+stdioServerYAML(t, "bad", "1", "")+stdioServerYAML(t, "quits", "exit", ""))
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	childPid(t, h, "bad")
	if code, body := toolCall(h, "good", "pid", nil); code != http.StatusBadGateway {
		t.Fatalf("call to good after its command was removed: status %d, body %s, want 502", code, body)
	}
	check("after the commands were swapped", map[string]bool{"good": false, "bad": true, "quits": false})

	// A working server that crashes is unhealthy until a later request has
	// restarted it. The restart waits out the respawn backoff (1s).
	pid := childPid(t, h, "bad")
	if code, body := toolCall(h, "bad", "die", nil); code != http.StatusBadGateway {
		t.Fatalf("call that crashes the server: status %d, body %s, want 502", code, body)
	}
	check("after a crash", map[string]bool{"good": false, "bad": false, "quits": false})
	deadline := time.Now().Add(waitLong)
	for {
		code, body := toolCall(h, "bad", "pid", nil)
		if code == http.StatusOK {
			if got, err := replyPid(body); err != nil || got == pid {
				t.Fatalf("reply after the crash from pid %d (%v), want a new child, not %d", got, err, pid)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server was not restarted after its crash: status %d, body %s", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	check("after the restart", map[string]bool{"good": false, "bad": true, "quits": false})
}

// When the gateway cannot be built, /mcp/ answers 503 for every server, so
// /health must not call a stdio server healthy.
func TestHealthStdioUnhealthyWhenGatewayNotBuilt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, stdioHeader+"servers:\n"+stdioServerYAML(t, "a", "1", ""))
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// No stdio manager: proxy.New refuses the stdio server.
	h, al := buildHandler(cfg, metrics.New(), integrity.NewStore(integrity.ModeOff), nil, nil, nil)
	t.Cleanup(func() { _ = al.Close() })

	if code, _ := toolCall(h, "a", "pid", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("call with no gateway: status %d, want 503", code)
	}
	// The exact text pins the probe: without it /health would fall back to an
	// HTTP GET of "stdio:<command>", which is unhealthy for the wrong reason.
	const want = "gateway misconfigured: this server is not being served"
	if s := healthByName(t, h)["a"]; s.Healthy || s.Error != want {
		t.Errorf("/health says a healthy=%v error=%q with no gateway, want unhealthy with %q", s.Healthy, s.Error, want)
	}
}
