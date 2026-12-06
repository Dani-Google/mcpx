package ratelimit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// fillTable gives the table maxToolLimiters entries whose buckets are in use
// (one token taken), so a sweep can't reclaim them while tool_rps is tiny.
func fillTable(t *testing.T, l *Limiter, prefix string) {
	t.Helper()
	for i := range maxToolLimiters {
		l.getToolLimiter(fmt.Sprintf("%s_%d", prefix, i)).Allow()
	}
	if n := len(l.tools); n != maxToolLimiters {
		t.Fatalf("table has %d entries after filling, want %d", n, maxToolLimiters)
	}
}

func toolCall(h http.Handler, name string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/mcp/a", strings.NewReader(toolCallBody(name)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Tool names come from the client, so the number of per-tool limiters must
// stay bounded no matter how many distinct names are sent (#109).
func TestPerToolLimitersAreBounded(t *testing.T) {
	// tool_rps is tiny, so a used bucket stays below full and is not swept.
	l := newTestLimiter(true, 1000, 1000, true, 0.001, 1)
	h := l.PerTool()(okHandler()) // per-tool only: the global limit must not drop requests here

	// A tool in use before the flood keeps its own limiter.
	known := l.getToolLimiter("read_file")
	known.Allow()

	for i := range 10000 {
		toolCall(h, fmt.Sprintf("junk_%d", i))
	}

	l.toolsMu.RLock()
	n := len(l.tools)
	l.toolsMu.RUnlock()
	if n != maxToolLimiters {
		t.Fatalf("%d named limiters after 10000 distinct names, want exactly %d", n, maxToolLimiters)
	}
	if got := l.getToolLimiter("read_file"); got != known {
		t.Error("a tool in use before the flood lost its own limiter")
	}

	// Names that find no room share one overflow limiter.
	a, b := l.getToolLimiter("new_after_cap_1"), l.getToolLimiter("new_after_cap_2")
	if a != b || a != l.overflow {
		t.Error("names past the cap should share the overflow limiter")
	}
}

// The overflow limiter uses tool_rps and tool_burst like a named one, so a
// caller rotating names past the cap shares a single burst.
func TestOverflowLimiterSharesOneBurst(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 0.001, 2)
	fillTable(t, l, "fill")
	h := l.PerTool()(okHandler()) // per-tool only: the global limit must not drop requests here

	var codes []int
	for i := range 3 {
		codes = append(codes, toolCall(h, fmt.Sprintf("rotate_%d", i)).Code)
	}
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK || codes[2] != http.StatusTooManyRequests {
		t.Errorf("rotating names past the cap: codes %v, want [200 200 429] (one shared burst of 2)", codes)
	}
}

// Names sent once and then left idle must not hold the table: once their
// buckets refill, a sweep frees the room and a real tool gets its own limiter.
func TestSweepReclaimsIdleEntries(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 1000, 1) // refills in 1ms
	h := l.PerTool()(okHandler()) // per-tool only: the global limit must not drop requests here
	for i := range maxToolLimiters {
		toolCall(h, fmt.Sprintf("junk_%d", i))
	}
	if n := len(l.tools); n != maxToolLimiters {
		t.Fatalf("table has %d entries before the sweep, want %d", n, maxToolLimiters)
	}
	time.Sleep(20 * time.Millisecond)

	got := l.getToolLimiter("write_file")
	if got == l.overflow {
		t.Fatal("a real tool landed in overflow although every junk bucket had refilled")
	}
	if l.getToolLimiter("write_file") != got {
		t.Error("the real tool's limiter is not kept after the sweep")
	}
	if n := len(l.tools); n > maxToolLimiters {
		t.Errorf("%d entries after sweep, want at most %d", n, maxToolLimiters)
	}
}

// Sweeps run at most once per sweepEvery, so a stream of new names against a
// busy full table doesn't scan it on every request.
func TestSweepIsRateLimited(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 1000, 1)
	l.sweepEvery = time.Hour
	fillTable(t, l, "fill")
	l.lastSweep = time.Now()
	time.Sleep(20 * time.Millisecond) // every bucket is full again

	if l.getToolLimiter("late") != l.overflow {
		t.Error("a name should go to overflow until the next sweep is due")
	}
	if n := len(l.tools); n != maxToolLimiters {
		t.Errorf("table swept early: %d entries", n)
	}

	l.lastSweep = time.Now().Add(-2 * time.Hour)
	if l.getToolLimiter("late") == l.overflow {
		t.Error("a due sweep should have freed room")
	}
}

// Dropping a refilled entry changes no decision: a fresh limiter starts with
// the same full bucket.
func TestSweptEntryBehavesLikeNew(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 1000, 3)
	lim := l.getToolLimiter("t")
	if lim.TokensAt(time.Now()) != float64(lim.Burst()) {
		t.Fatalf("a new limiter should start full")
	}
	fresh := rate.NewLimiter(rate.Limit(1000), 3)
	if lim.Burst() != fresh.Burst() || lim.Limit() != fresh.Limit() {
		t.Errorf("tool limiter settings differ from a fresh one")
	}
}

func TestToolLimitersBoundedUnderConcurrency(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 0.001, 1)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 1000 {
				l.getToolLimiter(fmt.Sprintf("g%d_%d", g, i)).Allow()
			}
		}()
	}
	wg.Wait()
	if n := len(l.tools); n != maxToolLimiters {
		t.Fatalf("%d named limiters, want exactly %d", n, maxToolLimiters)
	}
}

// Concurrent first calls for one name must all get the same limiter, or each
// racer would get a fresh burst.
func TestSameNameRaceGetsOneLimiter(t *testing.T) {
	for range 50 {
		l := newTestLimiter(true, 1000, 1000, true, 10, 1)
		var wg sync.WaitGroup
		got := make([]*rate.Limiter, 16)
		for i := range got {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got[i] = l.getToolLimiter("same")
			}()
		}
		wg.Wait()
		for i := range got {
			if got[i] != got[0] {
				t.Fatal("concurrent first calls for one name got different limiters")
			}
		}
	}
}

// A name longer than the spec's 128 characters is not stored as a key.
func TestLongToolNameUsesOverflow(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 1000, 1000)
	long := strings.Repeat("a", maxToolNameLen+1)
	if l.getToolLimiter(long) != l.overflow {
		t.Error("over-long name should use the overflow limiter")
	}
	if len(l.tools) != 0 {
		t.Errorf("over-long name was stored: %d keys", len(l.tools))
	}
	edge := strings.Repeat("b", maxToolNameLen)
	if l.getToolLimiter(edge) == l.overflow {
		t.Error("a 128-byte name should get its own limiter")
	}
}

// The 429 for a huge name must not echo the whole name back.
func TestRateLimitMessageTruncatesLongName(t *testing.T) {
	l := newTestLimiter(true, 1000, 1000, true, 0.001, 1)
	h := l.PerTool()(okHandler()) // per-tool only: the global limit must not drop requests here
	long := strings.Repeat("x", 100000)
	toolCall(h, long)
	rec := toolCall(h, long)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	var resp struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Error.Message) > 200 {
		t.Errorf("message is %d bytes, want the name cut short", len(resp.Error.Message))
	}
}
