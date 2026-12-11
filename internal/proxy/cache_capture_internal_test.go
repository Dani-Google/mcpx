package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/cache"
)

// headerCounter counts the status lines a handler sends.
type headerCounter struct {
	*httptest.ResponseRecorder
	headers int
}

func (h *headerCounter) WriteHeader(code int) {
	h.headers++
	h.ResponseRecorder.WriteHeader(code)
}

// flightHeld reports whether key still has a leader: a second Lead with a
// context that is already over comes back at once as a follower then, and
// would become the leader otherwise.
func flightHeld(cs *cache.Store, key string) bool {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lead, _ := cs.Lead(ctx, 0, key)
	if lead {
		cs.Release(0, key, nil)
	}
	return !lead
}

// Only the request that leads a flight may end it. A follower that got
// nothing from its leader calls the backend itself and carries a cache op
// too; when it ends, the flight on its key belongs to someone else.
func TestReleaseFlightIsOnlyForTheLeader(t *testing.T) {
	cs := cache.New(cache.Config{}, true)
	g := &Gateway{cache: cs}
	if lead, _ := cs.Lead(context.Background(), 0, "k"); !lead {
		t.Fatal("test should lead the flight")
	}
	g.releaseFlight(nil, nil)
	g.releaseFlight(&cacheOp{key: "k"}, nil)
	if !flightHeld(cs, "k") {
		t.Fatal("a request that does not lead the flight ended it")
	}
	op := &cacheOp{key: "k", lead: true}
	g.releaseFlight(op, nil)
	if flightHeld(cs, "k") {
		t.Fatal("the leader did not end its flight")
	}
	// The key is led again, by someone else; the old leader is done with it.
	if lead, _ := cs.Lead(context.Background(), 0, "k"); !lead {
		t.Fatal("test should lead the second flight")
	}
	g.releaseFlight(op, nil)
	if !flightHeld(cs, "k") {
		t.Fatal("a leader that had already released ended a later flight")
	}
}

// A reply that will not be cached must not be held in memory: from the moment
// the capture writer gives up, everything it has and everything that follows
// goes straight to the client. And it must say that it gave up before the
// first byte goes out, because that write can block on a slow client and the
// single-flight followers are let go by that signal (#224).
func TestCaptureWriterGivesUpBeforeWritingToTheClient(t *testing.T) {
	chunk := strings.Repeat("x", 100)
	for _, tc := range []struct {
		name string
		do   func(c *captureWriter)
		want string // what the client has been sent when do returns
	}{
		{"body over max", func(c *captureWriter) {
			for i := 0; i < 3; i++ {
				c.Write([]byte(chunk))
			}
		}, chunk + chunk + chunk},
		{"flush", func(c *captureWriter) {
			c.Write([]byte(chunk))
			c.Flush()
			c.Write([]byte(chunk))
		}, chunk + chunk},
		{"status other than 200", func(c *captureWriter) {
			c.WriteHeader(http.StatusBadGateway)
			c.Write([]byte(chunk))
		}, chunk},
		{"event stream", func(c *captureWriter) {
			c.Header().Set("Content-Type", "text/event-stream")
			c.WriteHeader(http.StatusOK)
			c.Write([]byte(chunk))
		}, chunk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &headerCounter{ResponseRecorder: httptest.NewRecorder()}
			gaveUp, sentBefore, headersBefore := 0, -1, -1
			c := newCaptureWriter(rec, 250, func() {
				gaveUp++
				sentBefore, headersBefore = rec.Body.Len(), rec.headers
			})
			tc.do(c)
			if gaveUp != 1 || sentBefore != 0 || headersBefore != 0 {
				t.Errorf("gave up %d times, with %d status lines and %d bytes already sent; want once, before the status line", gaveUp, headersBefore, sentBefore)
			}
			if rec.headers != 1 {
				t.Errorf("%d status lines were sent, want 1", rec.headers)
			}
			if got := rec.Body.String(); got != tc.want {
				t.Errorf("client was sent %d bytes, want %d: the rest is still held", len(got), len(tc.want))
			}
			if c.buf.Len() != 0 || c.body() != nil {
				t.Errorf("%d bytes are still buffered after giving up", c.buf.Len())
			}
			c.finish()
			if got := rec.Body.String(); got != tc.want {
				t.Errorf("finish wrote again: client has %d bytes, want %d", len(got), len(tc.want))
			}
		})
	}

	t.Run("a reply that fits is held until finish", func(t *testing.T) {
		rec := httptest.NewRecorder()
		gaveUp := 0
		c := newCaptureWriter(rec, 250, func() { gaveUp++ })
		c.Write([]byte(chunk))
		c.Write([]byte(chunk))
		if rec.Body.Len() != 0 || gaveUp != 0 || string(c.body()) != chunk+chunk {
			t.Fatalf("before finish: client has %d bytes, gave up %d times, %d bytes held", rec.Body.Len(), gaveUp, len(c.body()))
		}
		c.finish()
		if rec.Body.String() != chunk+chunk || gaveUp != 0 {
			t.Fatalf("after finish: client has %d bytes, gave up %d times", rec.Body.Len(), gaveUp)
		}
	})
}
