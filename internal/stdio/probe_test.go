package stdio

import (
	"context"
	"testing"
	"time"
)

// pollProbe waits until Probe's result satisfies want, or fails at the deadline.
func pollProbe(t *testing.T, c *Client, wantErr bool) error {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := c.Probe(context.Background())
		if (err != nil) == wantErr {
			return err
		}
		if time.Now().After(deadline) {
			t.Fatalf("Probe error = %v, want error: %v", err, wantErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A server that was never needed is idle, not unhealthy.
func TestProbeIdleNeverStarted(t *testing.T) {
	c := helperClient(t)
	if err := c.Probe(context.Background()); err != nil {
		t.Fatalf("idle client: %v", err)
	}
}

func TestProbeHealthyRunning(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	if err := c.Probe(context.Background()); err != nil {
		t.Fatalf("running client: %v", err)
	}
}

// A command that cannot be spawned reports its error.
func TestProbeSpawnFailure(t *testing.T) {
	c := NewClient("bad", Config{Command: "/nonexistent/mcpx-test-binary"})
	t.Cleanup(func() { c.Close() })
	if _, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)); err == nil {
		t.Fatal("expected spawn error")
	}
	if err := c.Probe(context.Background()); err == nil {
		t.Fatal("Probe reported healthy for a server that failed to spawn")
	}
}

// A child that dies reports an error until the next request respawns it.
func TestProbeDeadThenRespawned(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	if err := c.Probe(context.Background()); err != nil {
		t.Fatalf("before crash: %v", err)
	}
	_, _ = c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"test/crash"}`))
	if err := pollProbe(t, c, true); err == nil {
		t.Fatal("expected error after crash")
	}

	// The next request respawns the child (after the respawn backoff), and
	// Probe goes healthy again.
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"echo","params":1}`))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child never respawned: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := c.Probe(context.Background()); err != nil {
		t.Fatalf("after respawn: %v", err)
	}
}

// A server that is stuck on a request must not make Probe block: a health
// check has to answer promptly, and a live-but-slow child is healthy.
func TestProbeDoesNotBlockOnHungServer(t *testing.T) {
	cfg := helperConfig(t)
	cfg.RequestTimeout = 30 * time.Second
	c := NewClient("hung", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	callDone := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"test/hang"}`))
		callDone <- err
	}()
	// Wait until the hung call is actually pending.
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.pmu.Lock()
		n := len(c.pending)
		c.pmu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hung call never became pending")
		}
		time.Sleep(time.Millisecond)
	}

	res := make(chan error, 1)
	go func() { res <- c.Probe(context.Background()) }()
	select {
	case err := <-res:
		if err != nil {
			t.Fatalf("Probe on a live but busy server: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Probe blocked while a request was hung")
	}

	cancel()
	if err := <-callDone; err == nil {
		t.Fatal("cancelled call returned no error")
	}
}
