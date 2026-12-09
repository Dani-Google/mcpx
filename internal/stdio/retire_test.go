package stdio

import (
	"testing"
	"time"
)

// startDeaf brings up a client for name on m whose server has stopped reading
// stdin, so only a kill after shutdownGrace ends it. It returns the client and
// the server's pid.
func startDeaf(t *testing.T, m *Manager, name string) (*Client, int) {
	t.Helper()
	c := m.Ensure(name, helperConfig(t))
	initialize(t, c)
	call(t, c, `{"jsonrpc":"2.0","id":2,"method":"test/deaf"}`) // the reply means it is now deaf
	c.mu.Lock()
	pid := c.cmd.Process.Pid
	c.mu.Unlock()
	t.Cleanup(func() { killPid(pid) })
	return c, pid
}

// closeAllWithin runs m.CloseAll and fails if it has not returned within d.
func closeAllWithin(t *testing.T, m *Manager, d time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() { m.CloseAll(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("CloseAll still blocked after %s", d)
	}
	return time.Since(start)
}

// assertExited fails unless c's server process has already exited and been
// reaped. It checks at once, without polling: CloseAll must not return before
// the retired child is gone.
func assertExited(t *testing.T, c *Client, pid int) {
	t.Helper()
	c.mu.Lock()
	exited := c.exited
	c.mu.Unlock()
	select {
	case <-exited:
	default:
		t.Errorf("retired child %d still running after CloseAll returned", pid)
	}
	assertGoneNow(t, pid)
}

// A reload that changes a server's spawn settings retires its old child. If
// shutdown follows at once, CloseAll must still wait for that child, killing
// it once it ignores the stdin close for shutdownGrace (issue #204).
func TestCloseAllWaitsForChildRetiredByChange(t *testing.T) {
	m := NewManager()
	old, pid := startDeaf(t, m, "s")
	cfg := helperConfig(t)
	cfg.Args = []string{"-changed"}
	if m.Ensure("s", cfg) == old {
		t.Fatal("changed config should replace the client")
	}
	took := closeAllWithin(t, m, 3*shutdownGrace)
	t.Logf("CloseAll took %s", took)
	assertExited(t, old, pid)
}

// Same, for an entry removed from the config.
func TestCloseAllWaitsForChildRetiredByRemoval(t *testing.T) {
	m := NewManager()
	old, pid := startDeaf(t, m, "drop")
	m.Prune(map[string]bool{})
	took := closeAllWithin(t, m, 3*shutdownGrace)
	t.Logf("CloseAll took %s", took)
	assertExited(t, old, pid)
}

// A retirement that has already finished must not hold CloseAll up, and the
// manager must not keep a record of it.
func TestCloseAllAfterFinishedRetirementIsQuick(t *testing.T) {
	m := NewManager()
	c := m.Ensure("s", helperConfig(t))
	initialize(t, c) // a well-behaved server: exits on stdin close
	m.Prune(map[string]bool{})
	deadline := time.Now().Add(3 * shutdownGrace)
	for {
		m.mu.Lock()
		n := len(m.retiring)
		m.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retirement of a well-behaved child still recorded after %s", 3*shutdownGrace)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if took := closeAllWithin(t, m, shutdownGrace); took > shutdownGrace/3 {
		t.Errorf("CloseAll took %s with nothing left to close", took)
	}
}
