package stdio

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"sync"
	"testing"
	"time"
)

// TestMain doubles as the fake MCP stdio server: when re-executed with
// MCPX_STDIO_HELPER set, the test binary speaks newline-delimited JSON-RPC
// on stdin/stdout instead of running tests.
func TestMain(m *testing.M) {
	if os.Getenv("MCPX_STDIO_HELPER") == "1" {
		helperMain()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// helperMain implements a minimal MCP stdio server with test hooks:
// test/initCount and test/notifyCount expose per-process handshake counters,
// test/crash exits abruptly, test/sleep delays its reply.
func helperMain() {
	if os.Getenv("MCPX_STDIO_HELPER") == "1" && os.Getenv("MCPX_STDIO_GRANDCHILD") == "1" {
		time.Sleep(time.Minute)
		return
	}
	var in io.Reader = os.Stdin
	if every, err := time.ParseDuration(os.Getenv("MCPX_STDIO_SLOW_STDIN")); err == nil {
		in = slowReader{os.Stdin, every}
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	out := json.NewEncoder(os.Stdout)
	initCount, notifyCount := 0, 0
	for sc.Scan() {
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			continue
		}
		reply := func(result any) {
			out.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result})
		}
		switch msg.Method {
		case "initialize":
			initCount++
			if d, err := time.ParseDuration(os.Getenv("MCPX_STDIO_SLOW_INIT")); err == nil {
				time.Sleep(d)
			}
			reply(map[string]any{"protocolVersion": "2024-11-05", "serverInfo": map[string]any{"name": "helper"}})
		case "notifications/initialized":
			notifyCount++
		case "test/initCount":
			reply(initCount)
		case "test/notifyCount":
			reply(notifyCount)
		case "test/env":
			reply(os.Environ())
		case "test/crash":
			os.Exit(1)
		case "test/sleep":
			var ms int
			json.Unmarshal(msg.Params, &ms)
			time.Sleep(time.Duration(ms) * time.Millisecond)
			reply("slept")
		case "test/spawn":
			// Leave a grandchild that inherits stdout and outlives this
			// process, then reply with its pid.
			gc := exec.Command(os.Args[0])
			gc.Env = append(os.Environ(), "MCPX_STDIO_GRANDCHILD=1")
			gc.Stdout = os.Stdout
			if err := gc.Start(); err != nil {
				reply(err.Error())
				continue
			}
			reply(gc.Process.Pid)
		case "test/replyThenExit":
			// Reply, leave a grandchild holding stdout, and exit at once.
			gc := exec.Command(os.Args[0])
			gc.Env = append(os.Environ(), "MCPX_STDIO_GRANDCHILD=1")
			gc.Stdout = os.Stdout
			_ = gc.Start()
			reply("last words")
			os.Exit(0)
		case "test/deaf":
			reply("ready")
			time.Sleep(time.Hour) // then ignores stdin closing
		case "test/bannerThenReplyThenExit":
			gc := exec.Command(os.Args[0])
			gc.Env = append(os.Environ(), "MCPX_STDIO_GRANDCHILD=1")
			gc.Stdout = os.Stdout
			_ = gc.Start()
			os.Stdout.WriteString("not json\n")
			time.Sleep(50 * time.Millisecond)
			reply("after banner")
			os.Exit(0)
		case "test/hang":
			// never replies
		case "test/big":
			var n int
			json.Unmarshal(msg.Params, &n)
			reply(strings.Repeat("x", n))
		case "test/len":
			reply(len(msg.Params))
		case "echo":
			reply(json.RawMessage(msg.Params))
		case "tools/list":
			reply(map[string]any{"tools": []map[string]any{{"name": "echo"}, {"name": "secret"}}})
		default:
			out.Encode(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32601, "message": "unknown method"}})
		}
	}
}

// slowReader takes at most 8 KiB per interval: slow, but never stalled.
type slowReader struct {
	r     io.Reader
	every time.Duration
}

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.every)
	return s.r.Read(p[:min(len(p), 8<<10)])
}

func helperConfig(t *testing.T) Config {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return Config{
		Command: exe,
		Env:     map[string]string{"MCPX_STDIO_HELPER": "1"},
	}
}

func helperClient(t *testing.T) *Client {
	t.Helper()
	c := NewClient("test", helperConfig(t))
	t.Cleanup(func() { c.Close() })
	return c
}

func call(t *testing.T, c *Client, body string) map[string]json.RawMessage {
	t.Helper()
	resp, err := c.Call(context.Background(), []byte(body))
	if err != nil {
		t.Fatalf("Call(%s): %v", body, err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(resp, &m); err != nil {
		t.Fatalf("decode response %q: %v", resp, err)
	}
	return m
}

func initialize(t *testing.T, c *Client) {
	t.Helper()
	call(t, c, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
}

func intResult(t *testing.T, m map[string]json.RawMessage) int {
	t.Helper()
	var n int
	if err := json.Unmarshal(m["result"], &n); err != nil {
		t.Fatalf("non-integer result %s: %v", m["result"], err)
	}
	return n
}

func TestCallRestoresCallerID(t *testing.T) {
	c := helperClient(t)
	for _, id := range []string{`"abc-123"`, `42`, `0`} {
		resp := call(t, c, `{"jsonrpc":"2.0","id":`+id+`,"method":"echo","params":{"x":1}}`)
		if got := strings.TrimSpace(string(resp["id"])); got != id {
			t.Errorf("response id = %s, want %s", got, id)
		}
		if string(resp["result"]) != `{"x":1}` {
			t.Errorf("result = %s, want {\"x\":1}", resp["result"])
		}
	}
}

func TestInitializeServedFromCache(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	// A second client initializing must not re-handshake the shared child.
	resp := call(t, c, `{"jsonrpc":"2.0","id":"second","method":"initialize","params":{}}`)
	if !strings.Contains(string(resp["result"]), "helper") {
		t.Fatalf("cached initialize result = %s", resp["result"])
	}
	if got := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":3,"method":"test/initCount"}`)); got != 1 {
		t.Errorf("child saw %d initialize requests, want 1", got)
	}
}

func TestDuplicateInitializedNotificationSwallowed(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	for i := 0; i < 3; i++ {
		if err := c.Notify([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
			t.Fatalf("Notify: %v", err)
		}
	}
	if got := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":4,"method":"test/notifyCount"}`)); got != 1 {
		t.Errorf("child saw %d initialized notifications, want 1", got)
	}
}

func TestCrashRespawnReplaysHandshake(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	if err := c.Notify([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if _, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"test/crash"}`)); err == nil {
		t.Fatal("expected error from crashed child")
	}
	// Wait out the respawn backoff, then verify the fresh child was
	// re-initialized by the gateway, not by any client.
	time.Sleep(respawnBackoff + 100*time.Millisecond)
	if got := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":6,"method":"test/initCount"}`)); got != 1 {
		t.Errorf("respawned child saw %d initialize requests, want 1 (replayed)", got)
	}
	if got := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":7,"method":"test/notifyCount"}`)); got != 1 {
		t.Errorf("respawned child saw %d initialized notifications, want 1 (replayed)", got)
	}
}

func TestRequestTimeout(t *testing.T) {
	cfg := helperConfig(t)
	cfg.RequestTimeout = 100 * time.Millisecond
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	start := time.Now()
	_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"test/sleep","params":5000}`))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout took %s, want ~100ms", elapsed)
	}
}

func TestConcurrentCalls(t *testing.T) {
	c := helperClient(t)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"echo","params":{"n":%d}}`, i, i)
			resp, err := c.Call(context.Background(), []byte(body))
			if err != nil {
				errs <- err
				return
			}
			var m struct {
				ID     int            `json:"id"`
				Result map[string]int `json:"result"`
			}
			if err := json.Unmarshal(resp, &m); err != nil {
				errs <- err
				return
			}
			if m.ID != i || m.Result["n"] != i {
				errs <- fmt.Errorf("call %d got id=%d n=%d", i, m.ID, m.Result["n"])
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestManagerEnsureReusesUnchanged(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.CloseAll)
	cfg := helperConfig(t)
	a := m.Ensure("s", cfg)
	if b := m.Ensure("s", cfg); b != a {
		t.Error("unchanged config should reuse the client")
	}
	cfg.Args = []string{"-changed"}
	if b := m.Ensure("s", cfg); b == a {
		t.Error("changed config should replace the client")
	}
}

func TestManagerPrune(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.CloseAll)
	m.Ensure("keep", helperConfig(t))
	m.Ensure("drop", helperConfig(t))
	m.Prune(map[string]bool{"keep": true})
	if _, ok := m.clients["drop"]; ok {
		t.Error("pruned client still registered")
	}
	if _, ok := m.clients["keep"]; !ok {
		t.Error("active client was pruned")
	}
}

func TestOversizedReplyFailsCallAndKillsChild(t *testing.T) {
	cfg := helperConfig(t)
	cfg.MaxLineBytes = 4096
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)

	start := time.Now()
	_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"test/big","params":100000}`))
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want a size-limit error", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s: the call waited for a timeout instead of failing at once", d)
	}

	// The child was killed; the next call respawns it and works.
	time.Sleep(respawnBackoff + 100*time.Millisecond)
	m := call(t, c, `{"jsonrpc":"2.0","id":3,"method":"echo","params":"ok"}`)
	if string(m["result"]) != `"ok"` {
		t.Errorf("after respawn: %s", m["result"])
	}
}

func TestReplyUnderLimitPasses(t *testing.T) {
	cfg := helperConfig(t)
	cfg.MaxLineBytes = 4096
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	m := call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/big","params":1000}`)
	if len(m["result"]) != 1002 {
		t.Errorf("result length = %d", len(m["result"]))
	}
}

// With two calls in flight, the line over the limit cannot be matched to one
// of them: neither is blamed with ErrReplyTooLarge, both fail at once.
func TestOversizedReplyWithConcurrentCalls(t *testing.T) {
	cfg := helperConfig(t)
	cfg.MaxLineBytes = 4096
	cfg.LimitName = "limits.max_response_bytes"
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)

	errs := make(chan error, 2)
	go func() {
		_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":10,"method":"test/hang"}`))
		errs <- err
	}()
	// Wait until the hanging call is pending.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.pmu.Lock()
		n := len(c.pending)
		c.pmu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hanging call never became pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
	go func() {
		_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":11,"method":"test/big","params":100000}`))
		errs <- err
	}()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errs:
			if err == nil {
				t.Fatal("call succeeded")
			}
			if errors.Is(err, ErrReplyTooLarge) {
				t.Errorf("call blamed with ErrReplyTooLarge although the line could not be matched to it: %v", err)
			}
			if !strings.Contains(err.Error(), "limits.max_response_bytes") {
				t.Errorf("error does not name the limit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("call still waiting")
		}
	}
}

func TestOversizedReplyNamesLimit(t *testing.T) {
	cfg := helperConfig(t)
	cfg.MaxLineBytes = 4096
	cfg.LimitName = "limits.max_tools_list_bytes"
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"test/big","params":100000}`))
	if !errors.Is(err, ErrReplyTooLarge) || !strings.Contains(err.Error(), "limits.max_tools_list_bytes") {
		t.Fatalf("err = %v", err)
	}
}

func childEnvNames(t *testing.T, cfg Config) map[string]string {
	t.Helper()
	c := NewClient("envtest", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	var env []string
	if err := json.Unmarshal(call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/env"}`)["result"], &env); err != nil {
		t.Fatalf("decode env: %v", err)
	}
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestChildSeesGatewayEnvByDefault(t *testing.T) {
	t.Setenv("MCPX_TEST_GATEWAY_SECRET", "s3cret")
	if got := childEnvNames(t, helperConfig(t))["MCPX_TEST_GATEWAY_SECRET"]; got != "s3cret" {
		t.Fatalf("default mode must keep inheriting; got %q", got)
	}
}

func TestCleanEnvHidesGatewayVariables(t *testing.T) {
	t.Setenv("MCPX_TEST_GATEWAY_SECRET", "s3cret")
	t.Setenv("MCPX_TEST_ALLOWED", "ok")
	cfg := helperConfig(t)
	cfg.CleanEnv = true
	cfg.EnvAllow = []string{"MCPX_TEST_ALLOWED"}
	got := childEnvNames(t, cfg)
	if _, leaked := got["MCPX_TEST_GATEWAY_SECRET"]; leaked {
		t.Fatal("gateway secret reached the child")
	}
	if got["MCPX_TEST_ALLOWED"] != "ok" {
		t.Fatalf("env_allow variable missing: %v", got)
	}
	if got["MCPX_STDIO_HELPER"] != "1" {
		t.Fatal("configured env missing")
	}
	if got["PATH"] == "" {
		t.Fatal("PATH should pass through")
	}
}

func TestChildEnv(t *testing.T) {
	parent := []string{"PATH=/bin", "HOME=/h", "TOKEN=t", "EXTRA=e", "EMPTYPATH_TEST=1"}
	tests := []struct {
		name string
		cfg  Config
		want []string
	}{
		{"inherit", Config{}, parent},
		{"inherit with override", Config{Env: map[string]string{"TOKEN": "x"}}, []string{"PATH=/bin", "HOME=/h", "EXTRA=e", "EMPTYPATH_TEST=1", "TOKEN=x"}},
		{"clean", Config{CleanEnv: true}, []string{"PATH=/bin", "HOME=/h"}},
		{"clean allow", Config{CleanEnv: true, EnvAllow: []string{"EXTRA"}}, []string{"PATH=/bin", "HOME=/h", "EXTRA=e"}},
		{"clean override PATH", Config{CleanEnv: true, Env: map[string]string{"PATH": "/opt"}}, []string{"HOME=/h", "PATH=/opt"}},
		{"clean explicit empty value", Config{CleanEnv: true, Env: map[string]string{"HOME": ""}}, []string{"PATH=/bin", "HOME="}},
		{"clean allowlist ignores prefix lookalikes", Config{CleanEnv: true, EnvAllow: []string{"TOKE"}}, []string{"PATH=/bin", "HOME=/h"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ChildEnv(tt.cfg, parent)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	// PATH unset in the parent stays unset: nothing is invented.
	if got := ChildEnv(Config{CleanEnv: true}, []string{"HOME=/h", "X=1"}); !reflect.DeepEqual(got, []string{"HOME=/h"}) {
		t.Fatalf("got %v", got)
	}
	// A value containing '=' survives.
	if got := ChildEnv(Config{CleanEnv: true}, []string{"PATH=/a=b"}); !reflect.DeepEqual(got, []string{"PATH=/a=b"}) {
		t.Fatalf("got %v", got)
	}
}

func TestEnsureTreatsEmptyEnvAllowAsAbsent(t *testing.T) {
	m := NewManager()
	defer m.CloseAll()
	a := m.Ensure("x", FromServerConfig(config.ServerConfig{Command: "c", EnvAllow: []string{}}))
	b := m.Ensure("x", FromServerConfig(config.ServerConfig{Command: "c"}))
	if a != b {
		t.Fatal("empty env_allow vs absent restarted the child")
	}
}

func TestChildEnvCleanNeverNil(t *testing.T) {
	got := ChildEnv(Config{CleanEnv: true}, []string{"SECRET_TOKEN=x"})
	if got == nil || len(got) != 0 {
		t.Fatalf("got %#v, want empty non-nil slice (nil would make exec inherit the gateway environment)", got)
	}
}

func TestDrainStderrCapsLinesAndKeepsReading(t *testing.T) {
	long := strings.Repeat("x", 300000)
	in := "first\r\n" + long + "\nmiddle\n" + long + "\n" + "last no newline"
	var got []string
	c := NewClient("t", Config{OnStderr: func(l string) { got = append(got, l) }})
	c.drainStderr(strings.NewReader(in))
	if len(got) != 5 || got[0] != "first" || got[2] != "middle" || got[4] != "last no newline" {
		t.Fatalf("lines = %d: %.80q", len(got), got)
	}
	if !strings.HasSuffix(got[1], "xxx") || len(got[1]) > stderrLineCap+8 {
		t.Fatalf("long line not capped: %d bytes", len(got[1]))
	}
}

func TestDrainStderrKeepsEndOfLongLine(t *testing.T) {
	in := strings.Repeat("p", 200000) + "EADDRINUSE\n" + "next\n"
	var got []string
	c := NewClient("t", Config{OnStderr: func(l string) { got = append(got, l) }})
	c.drainStderr(strings.NewReader(in))
	if len(got) != 2 || !strings.HasSuffix(got[0], "EADDRINUSE") || !strings.Contains(got[0], " ... ") || got[1] != "next" {
		t.Fatalf("got %d lines, first ends %q", len(got), got[0][max(0, len(got[0])-20):])
	}
}

// closeWithin runs c.Close and fails the test if it does not return in d.
func closeWithin(t *testing.T, c *Client, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { _ = c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("Close still blocked after %s: a grandchild holding stdout stalled it", d)
	}
}

// A server that exits on stdin close but leaves a grandchild holding its
// stdout must not stall Close (issue #161).
func TestCloseWithGrandchildHoldingStdout(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	pid := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/spawn"}`))
	t.Cleanup(func() { killPid(pid) })
	start := time.Now()
	closeWithin(t, c, 2*time.Second)
	t.Logf("Close took %s", time.Since(start))
	assertGone(t, pid) // killed with the group while the exited server was still unreaped
}

// Same, for a server that ignores the stdin close and has to be killed.
func TestCloseKillsDeafServerWithGrandchild(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	pid := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/spawn"}`))
	t.Cleanup(func() { killPid(pid) })
	call(t, c, `{"jsonrpc":"2.0","id":3,"method":"test/deaf"}`) // the reply means it is now deaf
	start := time.Now()
	closeWithin(t, c, shutdownGrace+3*time.Second)
	t.Logf("Close took %s", time.Since(start))
	assertGone(t, pid)
}

// A grandchild that outlives the server must not stall the read loop: the
// failure of in-flight calls and the respawn must not wait for it either.
func TestExitedServerWithGrandchildFailsPendingCall(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	pid := intResult(t, call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/spawn"}`))
	t.Cleanup(func() { killPid(pid) })
	start := time.Now()
	_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"test/crash"}`))
	if err == nil {
		t.Fatal("expected an error from the crashed server")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("pending call failed after %s, want well under the 30s request timeout", d)
	}
}

// A reply written just before the server exits is still delivered even
// though a grandchild keeps stdout open past the exit.
func TestReplyBeforeExitWithGrandchildIsDelivered(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	out := call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/replyThenExit"}`)
	if got := string(out["result"]); got != `"last words"` {
		t.Errorf("result = %s, want the reply written before exit", got)
	}
}

// A consumer that is slower than the exit grace must still get a reply that
// was already in the pipe when the server exited: the read deadline only
// counts time spent waiting on an idle pipe, not time spent in the callback.
func TestSlowReaderStillGetsReplyAfterExit(t *testing.T) {
	cfg := helperConfig(t)
	cfg.OnInvalidJSON = func(string) { time.Sleep(4 * stdoutExitGrace) }
	c := NewClient("test", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	out := call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/bannerThenReplyThenExit"}`)
	if got := string(out["result"]); got != `"after banner"` {
		t.Errorf("result = %s, want the reply that followed the banner", got)
	}
}
