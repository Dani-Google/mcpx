package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const minimalYAML = `
listen: ":8080"
servers:
  - name: filesystem
    url: http://localhost:3001
`

const updatedYAML = `
listen: ":9090"
servers:
  - name: filesystem
    url: http://localhost:3001
  - name: database
    url: http://localhost:3002
`

const invalidYAML = `
listen: ""
servers:
  - name: filesystem
    url: http://localhost:3001
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestWatch_ReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var reloads atomic.Int32
	gotCfg := make(chan *Config, 4)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		reloads.Add(1)
		gotCfg <- c
		return nil
	}, func(err error) {
		t.Errorf("unexpected watcher error: %v", err)
	})

	// Wait a tick — the initial state should NOT trigger a reload.
	time.Sleep(80 * time.Millisecond)
	if got := reloads.Load(); got != 0 {
		t.Fatalf("expected no reload before file change, got %d", got)
	}

	// Ensure the mtime actually advances on filesystems with coarse
	// timestamp resolution (some Windows FS have ~100ms granularity).
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, updatedYAML)

	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090, got %q", c.Listen)
		}
		if len(c.Servers) != 2 {
			t.Errorf("expected 2 servers after reload, got %d", len(c.Servers))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not reload within 2s")
	}
}

func TestWatch_InvalidConfigReportedButKeepsWatching(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var reloads atomic.Int32
	var errs atomic.Int32
	gotCfg := make(chan *Config, 4)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		reloads.Add(1)
		gotCfg <- c
		return nil
	}, func(err error) {
		errs.Add(1)
	})

	// First write an invalid config.
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, invalidYAML)

	// Wait for the error to be reported.
	deadline := time.Now().Add(2 * time.Second)
	for errs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if errs.Load() == 0 {
		t.Fatal("expected an error for invalid config")
	}
	if reloads.Load() != 0 {
		t.Fatalf("expected no successful reload for invalid config, got %d", reloads.Load())
	}

	// Recovery: write a valid updated config, watcher should reload.
	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, updatedYAML)

	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090 after recovery, got %q", c.Listen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not recover after invalid config")
	}
}

func TestWatch_CancelStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Watch(ctx, path, 20*time.Millisecond, func(*Config) error { return nil }, nil)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("Watch did not return after context cancel")
	}
}

// A config that fails to load because of something outside the file (a spec
// URL that is briefly down, here a missing spec file) is retried on later
// ticks without the file changing again, and the failure is reported once.
func TestWatch_RetriesFailedLoadUntilItSucceeds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	var errs atomic.Int32
	gotCfg := make(chan *Config, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, 20*time.Millisecond, func(c *Config) error {
		gotCfg <- c
		return nil
	}, func(error) { errs.Add(1) })

	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, `{"servers": [{"name": "p", "transport": "openapi", "openapi": {"spec": "pets.json"}}]}`)
	time.Sleep(200 * time.Millisecond) // several failing ticks
	if n := errs.Load(); n != 1 {
		t.Fatalf("errors reported = %d, want exactly 1", n)
	}

	writeFile(t, filepath.Join(dir, "pets.json"), testSpec) // config file untouched
	select {
	case c := <-gotCfg:
		if len(c.Servers) != 1 || c.Servers[0].OpenAPI.Parsed == nil {
			t.Errorf("unexpected config after retry: %+v", c.Servers)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not retry the failed load")
	}
}

// A save that truncates the file before writing (os.WriteFile, many editors)
// can be observed as an empty file. An empty file parses as a valid config
// with no servers, so the watcher must never reload one.
func TestWatch_IgnoresEmptyFileMidWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	gotCfg := make(chan *Config, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, 10*time.Millisecond, func(c *Config) error {
		gotCfg <- c
		return nil
	}, nil)

	time.Sleep(150 * time.Millisecond)
	writeFile(t, path, "")
	select {
	case c := <-gotCfg:
		t.Fatalf("reloaded an empty file (listen %q, %d servers)", c.Listen, len(c.Servers))
	case <-time.After(200 * time.Millisecond):
	}

	writeFile(t, path, updatedYAML)
	select {
	case c := <-gotCfg:
		if c.Listen != ":9090" {
			t.Errorf("expected listen :9090, got %q", c.Listen)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not reload after the write completed")
	}
}

func TestWatch_FailedVersionBackoff(t *testing.T) {
	t.Run("explicit interval", func(t *testing.T) {
		checkFailedVersionBackoff(t, 2*time.Second)
	})
	t.Run("default interval", func(t *testing.T) {
		checkFailedVersionBackoff(t, 0)
	})
}

func checkFailedVersionBackoff(t *testing.T, pollInterval time.Duration) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	const interval = 2 * time.Second
	start := time.Unix(0, 0)
	now := start
	attempts, reports, reloads := 0, 0, 0
	loadErr := errors.New("spec unavailable")
	poll := configPoller(path, pollInterval, func() time.Time { return now }, func(string) (*Config, error) {
		attempts++
		now = now.Add(5 * time.Millisecond)
		return &Config{}, loadErr
	}, func(*Config) error {
		reloads++
		return nil
	}, func(error) { reports++ })

	writeFile(t, path, updatedYAML)
	now = start.Add(-interval)
	poll() // the first poll that sees a version waits for it to settle
	check := func(elapsed time.Duration, wantAttempts, wantReports int) {
		t.Helper()
		now = start.Add(elapsed)
		poll()
		if attempts != wantAttempts || reports != wantReports {
			t.Fatalf("at %v: attempts=%d reports=%d, want %d and %d", elapsed, attempts, reports, wantAttempts, wantReports)
		}
	}

	var elapsed time.Duration
	check(elapsed, 1, 1)
	delays := []int{2, 4, 8, 16, 32, 64, 128, 256, 300, 300}
	for i, seconds := range delays {
		elapsed += time.Duration(seconds) * time.Second
		if time.Duration(seconds)*time.Second > interval {
			check(elapsed-interval, i+1, 1)
		}
		check(elapsed, i+2, 1)
	}

	writeFile(t, path, invalidYAML)
	now = start.Add(elapsed)
	poll() // settle
	check(elapsed+interval, len(delays)+2, 2)
	loadErr = nil
	check(elapsed+2*interval, len(delays)+3, 2)
	check(elapsed+3*interval, len(delays)+3, 2)
	if reloads != 1 {
		t.Fatalf("reloads=%d, want 1", reloads)
	}
}

// A write that pauses part way can leave a prefix on disk that is valid
// YAML by itself, such as everything before the auth block (#193). The
// watcher must not load a version until it has stayed the same for about
// one interval of wall time.
func TestWatch_WaitsForFileToSettle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	var got []*Config
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(c *Config) error {
		got = append(got, c)
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	// First half of a two-step write: valid on its own.
	writeFile(t, path, updatedYAML)
	poll()
	if len(got) != 0 {
		t.Fatalf("loaded a version on the first poll that saw it (listen %q)", got[0].Listen)
	}

	// The write finishes before the next poll: the half version is never applied.
	now = now.Add(time.Second)
	writeFile(t, path, updatedYAML+"auth:\n  enabled: true\n  type: bearer\n  token: s3cret-token-value\n")
	poll()
	if len(got) != 0 {
		t.Fatalf("loaded a version that was still changing (listen %q)", got[0].Listen)
	}

	// Unchanged for one interval: now it loads, once.
	now = now.Add(time.Second)
	poll()
	now = now.Add(time.Second)
	poll()
	if len(got) != 1 {
		t.Fatalf("reloads=%d after the file settled, want 1", len(got))
	}
	if got[0].Auth == nil || !got[0].Auth.Enabled {
		t.Fatalf("applied config has auth off, want the complete file")
	}
}

// After a slow poll the ticker can fire again at once, so two polls can run
// milliseconds apart. Seeing the same version twice that close together is
// not proof that the writer has finished.
func TestWatch_SettleIsTimeNotPollCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	reloads := 0
	poll := configPoller(path, 2*time.Second, func() time.Time { return now }, Load, func(*Config) error {
		reloads++
		return nil
	}, func(err error) { t.Errorf("unexpected watcher error: %v", err) })

	writeFile(t, path, updatedYAML)
	poll()
	now = now.Add(5 * time.Millisecond) // back-to-back tick
	poll()
	if reloads != 0 {
		t.Fatalf("loaded a version seen for only 5ms")
	}
	now = now.Add(2 * time.Second)
	poll()
	if reloads != 1 {
		t.Fatalf("reloads=%d after the version stayed for an interval, want 1", reloads)
	}
}

// A config that loads but can't be applied is tried again with the same
// backoff as one that does not load, and is reported once (#205).
func TestWatch_RetriesConfigThatFailsToApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	writeFile(t, path, minimalYAML)

	now := time.Unix(0, 0)
	applyErr := errors.New("building gateway")
	applies, reports, wantReports := 0, 0, 1
	poll := configPoller(path, time.Second, func() time.Time { return now }, Load, func(*Config) error {
		applies++
		return applyErr
	}, func(error) { reports++ })

	writeFile(t, path, updatedYAML)
	poll() // settle
	step := func(d time.Duration, wantApplies int) {
		t.Helper()
		now = now.Add(d)
		poll()
		if applies != wantApplies || reports != wantReports {
			t.Fatalf("at %v: applies=%d reports=%d, want %d and %d", now.Sub(time.Unix(0, 0)), applies, reports, wantApplies, wantReports)
		}
	}
	step(time.Second, 1)
	step(time.Second, 2) // first retry, after one interval
	step(time.Second, 2) // the second waits twice as long
	step(time.Second, 3) // and then runs
	applyErr = errors.New("another reason")
	wantReports = 2 // a new reason is reported, the old one was not again
	step(4*time.Second, 4)
	applyErr = nil         // whatever was missing is back
	step(8*time.Second, 5) // applied
	step(time.Hour, 5)     // and left alone from then on
}
