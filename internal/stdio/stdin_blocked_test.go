package stdio

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// bigCall is a request far larger than a pipe buffer, so writing it to a
// server that is not reading its stdin cannot complete.
func bigCall() []byte {
	return []byte(`{"jsonrpc":"2.0","id":7,"method":"echo","params":"` + strings.Repeat("a", 1<<20) + `"}`)
}

// deafClient returns a client whose server has stopped reading stdin.
func deafClient(t *testing.T, requestTimeout time.Duration) *Client {
	t.Helper()
	cfg := helperConfig(t)
	cfg.RequestTimeout = requestTimeout
	c := NewClient("deaf", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/deaf"}`) // the reply means it is now deaf
	return c
}

// errWithin waits for a call's result and fails the test if none comes in d.
func errWithin(t *testing.T, what string, done <-chan error, d time.Duration) {
	t.Helper()
	select {
	case err := <-done:
		if err == nil {
			t.Errorf("%s: no error from a server that does not read its stdin", what)
		}
	case <-time.After(d):
		t.Fatalf("%s still blocked after %s", what, d)
	}
}

// waitPending returns once a call is registered and its write has had time to
// fill the pipe and block (the write follows the registration at once).
func waitPending(t *testing.T, c *Client) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c.pmu.Lock()
		n := len(c.pending)
		c.pmu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("call never became pending")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
}

// A server that stops reading stdin must not block a call past
// request_timeout, nor the calls queued behind it (issue #179).
func TestCallToServerNotReadingStdinTimesOut(t *testing.T) {
	c := deafClient(t, time.Second)

	bigDone := make(chan error, 1)
	go func() { _, err := c.Call(context.Background(), bigCall()); bigDone <- err }()
	waitPending(t, c) // so the small call queues behind the blocked write
	smallDone := make(chan error, 1)
	go func() {
		_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"test/hang"}`))
		smallDone <- err
	}()
	errWithin(t, "big Call", bigDone, 10*time.Second)
	errWithin(t, "small Call behind it", smallDone, 10*time.Second)

	// The stuck server was stopped, so the client recovers with a fresh one.
	deadline := time.Now().Add(10 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":9,"method":"test/initCount"}`))
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("client did not recover after the stuck server was stopped: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Close must stop a server even while a write to it is blocked, without
// waiting for that write's request_timeout (issue #179).
func TestCloseWhileWriteBlocked(t *testing.T) {
	c := deafClient(t, time.Minute)

	done := make(chan error, 1)
	go func() { _, err := c.Call(context.Background(), bigCall()); done <- err }()
	waitPending(t, c)

	closeWithin(t, c, shutdownGrace+3*time.Second)
	errWithin(t, "Call during Close", done, 5*time.Second)
}

// Notify writes under the same lock and must be bounded the same way.
func TestNotifyToServerNotReadingStdinTimesOut(t *testing.T) {
	c := deafClient(t, time.Second)
	note := []byte(`{"jsonrpc":"2.0","method":"notifications/progress","params":"` + strings.Repeat("a", 1<<20) + `"}`)
	done := make(chan error, 1)
	go func() { done <- c.Notify(note) }()
	errWithin(t, "Notify", done, 10*time.Second)
}

// A server that reads slowly but steadily is healthy: the bound is on a write
// that makes no progress, not on how long the whole write takes.
func TestSlowButSteadyReaderIsNotKilled(t *testing.T) {
	cfg := helperConfig(t)
	cfg.Env["MCPX_STDIO_SLOW_STDIN"] = "48ms"
	// Long enough that the reply, which is waited for with the same timeout
	// once the write is done, has plenty of room on a loaded machine.
	cfg.RequestTimeout = 1500 * time.Millisecond
	c := NewClient("slow", cfg)
	t.Cleanup(func() { c.Close() })

	// 768 KiB at 8 KiB per 48ms takes 4.5s or more, about three times
	// request_timeout, while some 250 KiB still goes through per timeout.
	const size = 768 << 10
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"test/len","params":"` + strings.Repeat("a", size) + `"}`)
	start := time.Now()
	resp, err := c.Call(context.Background(), body)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Call to a slow but steady reader failed after %s: %v", elapsed, err)
	}
	if want := fmt.Sprintf(`"result":%d`, size+2); !strings.Contains(string(resp), want) {
		t.Errorf("server did not get the whole request: want %s in %.200s", want, resp)
	}
	if elapsed <= cfg.RequestTimeout {
		t.Fatalf("write took %s, not longer than request_timeout %s: the test proves nothing", elapsed, cfg.RequestTimeout)
	}
	t.Logf("write and reply took %s with request_timeout %s", elapsed, cfg.RequestTimeout)
}

// genRunning reads the child's generation and whether it is running.
func genRunning(c *Client) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen, c.running
}

// A caller whose context ends while its write is stuck gets its answer at
// once, not after request_timeout, and the half-written server is stopped
// like the stall watchdog stops it (issue #188).
func TestContextEndsStuckWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc, func())
		want error
	}{
		{"cancel", func() (context.Context, context.CancelFunc, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			return ctx, cancel, cancel
		}, context.Canceled},
		{"deadline", func() (context.Context, context.CancelFunc, func()) {
			// Long enough to be still running once the write is stuck.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			return ctx, cancel, func() {}
		}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := deafClient(t, time.Minute)
			gen, _ := genRunning(c)
			ctx, cancel, end := tc.ctx()
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := c.Call(ctx, bigCall()); done <- err }()
			waitPending(t, c)
			end()
			// request_timeout is a minute; 10s is far above the real time
			// (milliseconds) and far below the minute.
			select {
			case err := <-done:
				if !errors.Is(err, tc.want) {
					t.Errorf("Call error = %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("stuck write ignored the caller's context")
			}
			// The server took part of the line, so it must have been stopped:
			// the next call runs on a fresh one.
			ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel2()
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := c.Call(ctx2, []byte(`{"jsonrpc":"2.0","id":9,"method":"test/initCount"}`)); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("client did not recover after the half-written server was stopped")
				}
				time.Sleep(50 * time.Millisecond)
			}
			if g, _ := genRunning(c); g == gen {
				t.Errorf("server generation still %d: the half-written server was not replaced", g)
			}
		})
	}
}

// Probe (and so /health) answers at once while a write is stuck, instead of
// waiting for request_timeout (issue #188).
func TestProbeDuringStuckWrite(t *testing.T) {
	c := deafClient(t, time.Minute)
	go func() { _, _ = c.Call(context.Background(), bigCall()) }()
	waitPending(t, c)
	done := make(chan error, 1)
	go func() { done <- c.Probe(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Probe = %v, want nil for a running server", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Probe waited behind a stuck write")
	}
}

// A call queued behind a stuck write gives up when its own context ends, and
// giving up does not stop the server: it wrote nothing (issue #188).
func TestQueuedCallHonoursContext(t *testing.T) {
	c := deafClient(t, time.Minute)
	gen, _ := genRunning(c)
	go func() { _, _ = c.Call(context.Background(), bigCall()) }()
	waitPending(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":8,"method":"test/hang"}`))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("queued Call error = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("queued Call ignored its context behind a stuck write")
	}
	if g, running := genRunning(c); g != gen || !running {
		t.Errorf("after a queued call gave up: gen %d running %v, want gen %d running", g, running, gen)
	}
}

// A context that has already ended sends nothing, so the server is neither
// started nor stopped (issue #188).
func TestEndedContextDoesNotStopServer(t *testing.T) {
	cfg := helperConfig(t)
	c := NewClient("ended", cfg)
	t.Cleanup(func() { c.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"test/initCount"}`)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Call with an ended context = %v, want %v", err, context.Canceled)
	}
	if g, running := genRunning(c); g != 0 || running {
		t.Fatalf("gen %d running %v: a call with an ended context started the server", g, running)
	}
	initialize(t, c)
	gen, _ := genRunning(c)
	if _, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":3,"method":"test/initCount"}`)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Call with an ended context = %v, want %v", err, context.Canceled)
	}
	call(t, c, `{"jsonrpc":"2.0","id":4,"method":"test/initCount"}`)
	if g, running := genRunning(c); g != gen || !running {
		t.Errorf("gen %d running %v, want gen %d running: an unsent call stopped the server", g, running, gen)
	}
}

// A context that ends while the server is being restarted (its handshake
// replayed) has written nothing, so the fresh server is left running
// (issue #188).
func TestContextEndingDuringRespawnKeepsServer(t *testing.T) {
	cfg := helperConfig(t)
	cfg.Env["MCPX_STDIO_SLOW_INIT"] = "1s"
	c := NewClient("respawn", cfg)
	t.Cleanup(func() { c.Close() })
	initialize(t, c)
	gen, _ := genRunning(c)
	_, _ = c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"test/crash"}`))
	time.Sleep(respawnBackoff + 200*time.Millisecond)

	// The replay takes 1s, five times this deadline. The call would make the
	// server exit if it were written, so a server still running afterwards
	// shows that nothing was.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":3,"method":"test/crash"}`)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Call = %v, want %v", err, context.DeadlineExceeded)
	}
	respawned, _ := genRunning(c)
	if respawned != gen+1 {
		t.Fatalf("gen %d after the call, want %d (one respawn)", respawned, gen+1)
	}
	call(t, c, `{"jsonrpc":"2.0","id":4,"method":"test/initCount"}`)
	if g, running := genRunning(c); g != respawned || !running {
		t.Errorf("gen %d running %v, want gen %d running: a call that wrote nothing stopped the fresh server", g, running, respawned)
	}
}

// Cancelling a call whose request was written whole, while it waits for the
// reply, leaves the server running: its input stream is intact (issue #188).
func TestCancelAfterWriteKeepsServer(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	gen, _ := genRunning(c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"test/hang"}`))
		done <- err
	}()
	waitPending(t, c)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Call = %v, want %v", err, context.Canceled)
	}
	time.Sleep(100 * time.Millisecond) // room for a wrong kill to land
	call(t, c, `{"jsonrpc":"2.0","id":3,"method":"test/initCount"}`)
	if g, running := genRunning(c); g != gen || !running {
		t.Errorf("gen %d running %v, want gen %d running: cancelling a written call stopped the server", g, running, gen)
	}
}

// A request queued behind a write that ended with the server being stopped is
// written to a fresh server, once, instead of failing on the dead one's closed
// stdin. This holds whether the stuck write's caller left or the write stalled
// (review of #236).
func TestQueuedCallAfterStoppedWriteGetsFreshServer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		cancel  bool
	}{
		{"cancel", time.Minute, true},
		{"stall", 1500 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := deafClient(t, tc.timeout)
			gen, _ := genRunning(c)
			// Past the respawn backoff, so the queued call may start a new
			// server as soon as the old one is stopped.
			time.Sleep(respawnBackoff + 100*time.Millisecond)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _, _ = c.Call(ctx, bigCall()) }()
			waitPending(t, c)
			done := make(chan error, 1)
			go func() {
				qctx, qcancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer qcancel()
				_, err := c.Call(qctx, []byte(`{"jsonrpc":"2.0","id":8,"method":"test/initCount"}`))
				done <- err
			}()
			time.Sleep(100 * time.Millisecond) // the queued call waits for the write lock
			if tc.cancel {
				cancel()
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("queued call, made once, failed: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("queued call hung")
			}
			if g, running := genRunning(c); g != gen+1 || !running {
				t.Errorf("gen %d running %v, want gen %d running", g, running, gen+1)
			}
		})
	}
}

// Within the respawn backoff the queued call cannot start a new server; it
// fails with why the old one was stopped, and /health keeps that reason after
// the old process has been reaped (review of #236).
func TestQueuedCallInBackoffGetsRealCause(t *testing.T) {
	c := deafClient(t, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = c.Call(ctx, bigCall()) }()
	waitPending(t, c)
	done := make(chan error, 1)
	go func() {
		_, err := c.Call(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"test/initCount"}`))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	const cause = "cancelled while it was being written"
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), cause) {
			t.Fatalf("queued call error = %v, want one that says %q", err, cause)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("queued call hung")
	}
	time.Sleep(500 * time.Millisecond) // the read loop has reaped the old process
	if err := c.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), cause) {
		t.Errorf("Probe = %v, want an error that says %q", err, cause)
	}
}

// A cancel that lands after the last chunk is written and the write has been
// marked finished does not stop the server (review of #236).
func TestCancelJustAfterLastChunkKeepsServer(t *testing.T) {
	c := helperClient(t)
	initialize(t, c)
	gen, _ := genRunning(c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	testHookWriteFinished = func() {
		once.Do(func() {
			cancel()
			time.Sleep(100 * time.Millisecond) // room for the cancel's stop to run
		})
	}
	t.Cleanup(func() { testHookWriteFinished = nil })
	_, _ = c.Call(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"test/initCount"}`))
	testHookWriteFinished = nil
	call(t, c, `{"jsonrpc":"2.0","id":3,"method":"test/initCount"}`)
	if g, running := genRunning(c); g != gen || !running {
		t.Errorf("gen %d running %v, want gen %d running: a cancel after the write finished stopped the server", g, running, gen)
	}
}
