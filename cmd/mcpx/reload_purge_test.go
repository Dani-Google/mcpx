package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/cache"
	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

// purgeSecret is AWS's documented example access key id, not a real
// credential. inspection.dlp's cloud_keys rules match it.
const purgeSecret = "AKIAIOSFODNN7EXAMPLE"

// purgeBackend is an HTTP MCP server whose every tools/call reply carries
// purgeSecret. Its first call waits until release is closed, so a test can
// reload the gateway while that call is in flight.
type purgeBackend struct {
	url     string
	calls   atomic.Int32
	release chan struct{}
}

func newPurgeBackend(t *testing.T) *purgeBackend {
	t.Helper()
	be := &purgeBackend{release: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if be.calls.Add(1) == 1 {
			select {
			case <-be.release:
			case <-time.After(waitLong):
			}
		}
		body := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"key ` + purgeSecret + `"}]}}`
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(be.open) // never leave the first call waiting
	be.url = srv.URL
	return be
}

func (be *purgeBackend) open() {
	select {
	case <-be.release:
	default:
		close(be.release)
	}
}

// newCachingReloader is newTestReloader with the response cache the process
// would build from initial's cache section.
func newCachingReloader(t *testing.T, initial *config.Config) *reloader {
	t.Helper()
	mc := metrics.New()
	ts := integrity.NewStore(integrity.ModeOff)
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	cs := cache.New(cache.Config{}, true)
	h, al := buildHandler(initial, mc, ts, nil, sm, cs)
	rl := &reloader{
		handler:       newReloadableHandler(h),
		mc:            mc,
		ts:            ts,
		sm:            sm,
		cs:            cs,
		currentAudit:  al,
		initialListen: initial.Listen,
		lastApplied:   initial.LoadStarted(),
		authWasOn:     authOn(initial),
	}
	t.Cleanup(rl.closeAudit)
	return rl
}

// cachedCall sends one tools/call through h and returns the reply body and
// its X-Mcpx-Cache header.
func cachedCall(h http.Handler, server, tool, args string) (status int, body, cacheHdr string) {
	reqBody := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
	r := httptest.NewRequest(http.MethodPost, "/mcp/"+server, strings.NewReader(reqBody))
	r.Host = "127.0.0.1:8080"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String(), w.Header().Get("X-Mcpx-Cache")
}

type purgeResult struct {
	status         int
	body, cacheHdr string
}

func asyncCall(h http.Handler, server, tool, args string) <-chan purgeResult {
	ch := make(chan purgeResult, 1)
	go func() {
		s, b, c := cachedCall(h, server, tool, args)
		ch <- purgeResult{s, b, c}
	}()
	return ch
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitLong)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// redactReloadConfigs loads the config before the reload (cache on, no DLP)
// and the one after it (results redacted, purge_on_reload) for server.
func redactReloadConfigs(t *testing.T, server string) (before, after *config.Config) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeConfig(t, path, stdioHeader+"cache:\n  enabled: true\nservers:\n"+server)
	before, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	writeConfig(t, path, stdioHeader+"cache:\n  enabled: true\n  purge_on_reload: true\n"+
		"inspection:\n  dlp:\n    results: redact\nservers:\n"+server)
	after, err = config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return before, after
}

func purgeHTTPServer(url string) string {
	return fmt.Sprintf("  - name: up\n    transport: http\n    url: %q\n    cache:\n      tools:\n        lookup: { ttl: 1h }\n", url)
}

// A request that reached the backend under the old config and gets its
// reply after a reload that purges the cache must not leave that reply in
// the cache: the next identical call, under the new config, must be answered
// by the new config, here with the secret redacted (#245).
func TestReloadPurgeDropsReplyOfOldConfigRequest(t *testing.T) {
	be := newPurgeBackend(t)
	before, after := redactReloadConfigs(t, purgeHTTPServer(be.url))
	rl := newCachingReloader(t, before)

	old := asyncCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	waitUntil(t, "the old-config request to reach the backend", func() bool { return be.calls.Load() == 1 })

	if err := rl.apply(after); err != nil {
		t.Fatal(err)
	}
	be.open()
	if r := <-old; r.status != http.StatusOK {
		t.Fatalf("old-config request: status %d: %s", r.status, r.body)
	}

	status, body, hdr := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if status != http.StatusOK {
		t.Fatalf("new-config request: status %d: %s", status, body)
	}
	if strings.Contains(body, purgeSecret) {
		t.Errorf("new-config request got the reply cached by the old-config request (X-Mcpx-Cache: %s): %s", hdr, body)
	}
	if hdr != "miss" {
		t.Errorf("new-config request: X-Mcpx-Cache %q, want miss", hdr)
	}
	// The new config's own replies are cached as usual.
	_, body, hdr = cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if hdr != "hit" || strings.Contains(body, purgeSecret) {
		t.Errorf("second new-config request: X-Mcpx-Cache %q, want a hit on the redacted reply: %s", hdr, body)
	}
}

// Without purge_on_reload a reload keeps the cache, including a reply that
// arrives for a request still running under the old config.
func TestReloadWithoutPurgeKeepsReplyOfOldConfigRequest(t *testing.T) {
	be := newPurgeBackend(t)
	before, after := redactReloadConfigs(t, purgeHTTPServer(be.url))
	after.Cache.PurgeOnReload = false
	rl := newCachingReloader(t, before)

	old := asyncCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	waitUntil(t, "the old-config request to reach the backend", func() bool { return be.calls.Load() == 1 })
	if err := rl.apply(after); err != nil {
		t.Fatal(err)
	}
	be.open()
	<-old
	if _, _, hdr := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`); hdr != "hit" {
		t.Errorf("X-Mcpx-Cache %q after a reload without purge_on_reload, want hit", hdr)
	}
}

// A request under the new config that arrives while an identical request
// from the old config is still at the backend must not be handed the old
// request's reply through single-flight (#245).
func TestReloadPurgeNewRequestDoesNotShareOldConfigReply(t *testing.T) {
	be := newPurgeBackend(t)
	before, after := redactReloadConfigs(t, purgeHTTPServer(be.url))
	rl := newCachingReloader(t, before)
	key := cache.Key("up", "lookup", "", map[string]any{"q": "x"})

	old := asyncCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	waitUntil(t, "the old-config request to reach the backend", func() bool { return be.calls.Load() == 1 })

	if err := rl.apply(after); err != nil {
		t.Fatal(err)
	}
	fresh := asyncCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	// The new request either waits on the old one (the bug) or calls the
	// backend itself; let the old request finish only once it has done one.
	waitUntil(t, "the new-config request to wait or reach the backend", func() bool {
		return rl.cs.Waiters(key) == 1 || be.calls.Load() == 2
	})
	be.open()
	if r := <-old; r.status != http.StatusOK {
		t.Fatalf("old-config request: status %d: %s", r.status, r.body)
	}
	r := <-fresh
	if r.status != http.StatusOK {
		t.Fatalf("new-config request: status %d: %s", r.status, r.body)
	}
	if strings.Contains(r.body, purgeSecret) {
		t.Errorf("new-config request was handed the old-config reply (X-Mcpx-Cache: %s): %s", r.cacheHdr, r.body)
	}

	// Nor is anything from the old request served later.
	_, body, _ := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if strings.Contains(body, purgeSecret) {
		t.Errorf("a later new-config request got the old-config reply: %s", body)
	}
}

// The same holds on the stdio transport, which stores replies on its own
// path: a reply that arrives after the purging reload is not stored.
func TestReloadPurgeDropsStdioReplyOfOldConfigRequest(t *testing.T) {
	dir := t.TempDir()
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	server := stdioServerYAML(t, "kid", "1", "    cache:\n      tools:\n        slow: { ttl: 1h }\n")
	before, after := redactReloadConfigs(t, server)
	rl := newCachingReloader(t, before)
	args := fmt.Sprintf(`{"started":%q,"release":%q}`, started, release)

	old := asyncCall(rl.handler, "kid", "slow", args)
	waitUntil(t, "the old-config request to reach the child", func() bool {
		_, err := os.Stat(started)
		return err == nil
	})

	if err := rl.apply(after); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := <-old; r.status != http.StatusOK {
		t.Fatalf("old-config request: status %d: %s", r.status, r.body)
	}
	if n := rl.cs.Stats().Entries; n != 0 {
		t.Errorf("cache holds %d entries after the old-config reply, want 0", n)
	}
	if status, body, hdr := cachedCall(rl.handler, "kid", "slow", args); status != http.StatusOK || hdr != "miss" {
		t.Errorf("new-config request: status %d, X-Mcpx-Cache %q, want 200 and miss: %s", status, hdr, body)
	}
}

// A gateway built by a later reload that does not purge uses the generation
// the earlier purge started, so its replies are still cached.
func TestReloadAfterPurgeKeepsCaching(t *testing.T) {
	be := newPurgeBackend(t)
	be.open()
	before, purging := redactReloadConfigs(t, purgeHTTPServer(be.url))
	_, plain := redactReloadConfigs(t, purgeHTTPServer(be.url))
	plain.Cache.PurgeOnReload = false
	rl := newCachingReloader(t, before)
	for _, cfg := range []*config.Config{purging, plain} {
		if err := rl.apply(cfg); err != nil {
			t.Fatal(err)
		}
	}
	cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if _, _, hdr := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`); hdr != "hit" {
		t.Errorf("X-Mcpx-Cache %q on a repeated call after a purge and a plain reload, want hit", hdr)
	}
}

// A reload with purge_on_reload empties the cache: a reply cached before it
// is not served after it.
func TestReloadPurgeEmptiesCache(t *testing.T) {
	be := newPurgeBackend(t)
	be.open()
	before, after := redactReloadConfigs(t, purgeHTTPServer(be.url))
	rl := newCachingReloader(t, before)
	cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if _, _, hdr := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`); hdr != "hit" {
		t.Fatalf("X-Mcpx-Cache %q before the reload, want hit", hdr)
	}
	if err := rl.apply(after); err != nil {
		t.Fatal(err)
	}
	_, body, hdr := cachedCall(rl.handler, "up", "lookup", `{"q":"x"}`)
	if hdr != "miss" || strings.Contains(body, purgeSecret) {
		t.Errorf("after the purging reload: X-Mcpx-Cache %q, want miss with the secret redacted: %s", hdr, body)
	}
}
