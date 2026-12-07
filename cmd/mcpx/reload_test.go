package main

import (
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
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/metrics"
	"github.com/rohitgollarahalli/mcpx/internal/stdio"
)

func tagHandler(tag string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tag))
	})
}

func serve(h http.Handler) string {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	return w.Body.String()
}

// New requests see the swapped-in handler immediately, and a request already
// running finishes against the handler it started with.
func TestReloadableHandlerSwapKeepsInFlightOnOldHandler(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	releaseOld := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseOld) // never leave the handler goroutine blocked on a failure path
	old := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		_, _ = w.Write([]byte("old"))
	})
	r := newReloadableHandler(old)

	inflight := make(chan string, 1)
	go func() { inflight <- serve(r) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request never reached the old handler")
	}

	r.swap(tagHandler("new"))
	if got := serve(r); got != "new" {
		t.Fatalf("request after swap served by %q, want new", got)
	}

	releaseOld()
	select {
	case got := <-inflight:
		if got != "old" {
			t.Fatalf("in-flight request finished on %q, want old", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request did not finish")
	}
}

// Swapping while many requests are served must not race (run with -race),
// every response must come from one of the installed handlers, and once the
// last swap has returned every request sees the final handler.
func TestReloadableHandlerConcurrentSwap(t *testing.T) {
	r := newReloadableHandler(tagHandler("h0"))
	valid := map[string]bool{"h0": true, "h1": true, "h2": true, "final": true}

	var stop atomic.Bool
	var bad atomic.Value
	var served atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if got := serve(r); !valid[got] {
					bad.Store(got)
					return
				}
				served.Add(1)
			}
		}()
	}

	for i := 0; i < 200; i++ {
		r.swap(tagHandler([]string{"h1", "h2"}[i%2]))
	}
	// Make sure readers were really running across the swaps.
	deadline := time.Now().Add(5 * time.Second)
	for served.Load() < 100 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	r.swap(tagHandler("final"))
	stop.Store(true)
	wg.Wait()

	if v := bad.Load(); v != nil {
		t.Fatalf("response %q came from no installed handler", v)
	}
	if served.Load() < 100 {
		t.Fatalf("only %d requests served during swaps", served.Load())
	}
	for i := 0; i < 20; i++ {
		if got := serve(r); got != "final" {
			t.Fatalf("after last swap got %q, want final", got)
		}
	}
}

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hostStatus(h http.Handler, host string) int {
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// newTestReloader returns the production reloader (the one main uses for
// SIGHUP and -watch) wired to a fresh reloadable handler.
func newTestReloader(t *testing.T, initial *config.Config) *reloader {
	t.Helper()
	mc := metrics.New()
	ts := integrity.NewStore(integrity.ModeOff)
	sm := stdio.NewManager()
	t.Cleanup(sm.CloseAll)
	h, al := buildHandler(initial, mc, ts, nil, sm, nil)
	rl := &reloader{
		handler:       newReloadableHandler(h),
		mc:            mc,
		ts:            ts,
		sm:            sm,
		currentAudit:  al,
		initialListen: initial.Listen,
		lastApplied:   initial.LoadStarted(),
		authWasOn:     authOn(initial),
	}
	t.Cleanup(rl.closeAudit)
	return rl
}

// A valid edited config takes effect on the live handler; an invalid one is
// rejected and the previous config keeps serving.
func TestConfigReloadAppliesValidAndKeepsOldOnInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	const header = "listen: 127.0.0.1:8080\nauth:\n  enabled: false\n"
	writeConfig(t, path, header+"allowed_hosts: [\"a.example\"]\n")

	initial, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, initial)
	r := rl.handler
	if got := hostStatus(r, "a.example"); got != http.StatusOK {
		t.Fatalf("a.example before reload: %d, want 200", got)
	}
	if got := hostStatus(r, "b.example"); got != http.StatusForbidden {
		t.Fatalf("b.example before reload: %d, want 403", got)
	}

	// Valid reload: the allowed host changes.
	writeConfig(t, path, header+"allowed_hosts: [\"b.example\"]\n")
	if err := rl.loadAndApply(path); err != nil {
		t.Fatalf("valid config was rejected: %v", err)
	}
	if got := hostStatus(r, "b.example"); got != http.StatusOK {
		t.Fatalf("b.example after reload: %d, want 200", got)
	}
	if got := hostStatus(r, "a.example"); got != http.StatusForbidden {
		t.Fatalf("a.example after reload: %d, want 403", got)
	}

	// Invalid reloads: unknown key, and broken YAML. Neither may be applied.
	for name, body := range map[string]string{
		"unknown key": header + "allowed_hostz: [\"c.example\"]\n",
		"broken yaml": "listen: [unclosed\n",
	} {
		writeConfig(t, path, body)
		if err := rl.loadAndApply(path); err == nil {
			t.Fatalf("%s: invalid config was applied", name)
		}
		if got := hostStatus(r, "b.example"); got != http.StatusOK {
			t.Fatalf("%s: old config lost, b.example = %d, want 200", name, got)
		}
		if got := hostStatus(r, "c.example"); got != http.StatusForbidden {
			t.Fatalf("%s: c.example = %d, want 403", name, got)
		}
	}
}

// A reload must not drop settings that sit after a "---" separator. The
// file is rejected and the previous config, auth included, keeps serving
// (#192).
func TestConfigReloadRejectsSecondDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	const auth = "auth:\n  enabled: true\n  type: bearer\n  token: reload-secret-token\n"
	writeConfig(t, path, "listen: 127.0.0.1:8080\n"+auth)

	initial, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	rl := newTestReloader(t, initial)
	if got := mcpStatus(rl.handler, nil); got != http.StatusUnauthorized {
		t.Fatalf("before reload: status %d without a token, want 401", got)
	}
	withToken := map[string]string{"Authorization": "Bearer reload-secret-token"}
	if got := mcpStatus(rl.handler, withToken); got == http.StatusUnauthorized {
		t.Fatal("before reload: 401 with the right token")
	}

	// The same settings, but the auth block has moved below a separator.
	writeConfig(t, path, "listen: 127.0.0.1:8080\n---\n"+auth)
	err = rl.loadAndApply(path)
	if err == nil {
		t.Fatal("multi-document config was applied on reload")
	}
	if !strings.Contains(err.Error(), "more than one YAML document") {
		t.Errorf("error %q does not name the problem", err)
	}
	if strings.Contains(err.Error(), "reload-secret-token") {
		t.Errorf("error %q echoes the token", err)
	}
	if got := mcpStatus(rl.handler, nil); got != http.StatusUnauthorized {
		t.Fatalf("after rejected reload: status %d without a token, want 401 (auth was dropped)", got)
	}
}
