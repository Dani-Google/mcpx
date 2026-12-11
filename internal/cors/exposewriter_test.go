package cors

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const fullExpose = "Mcp-Session-Id, WWW-Authenticate"

func newTestWriter(upstream bool) (*exposeWriter, *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	rec.Header().Set("Access-Control-Expose-Headers", fullExpose)
	rec.Header().Add("Vary", "Origin")
	f := new(atomic.Bool)
	f.Store(upstream)
	return newExposeWriter(rec, f), rec
}

func TestExposeWriterSwapsOnFinalStatus(t *testing.T) {
	for _, code := range []int{200, 204, 304, 401, 500, http.StatusSwitchingProtocols} {
		w, rec := newTestWriter(true)
		w.WriteHeader(code)
		if got := rec.Header().Get("Access-Control-Expose-Headers"); got != exposeHeadersUpstream {
			t.Errorf("status %d: Expose-Headers = %q, want %q", code, got, exposeHeadersUpstream)
		}
	}
}

func TestExposeWriterKeepsFullListWithoutUpstreamChallenge(t *testing.T) {
	w, rec := newTestWriter(false)
	w.WriteHeader(200)
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != fullExpose {
		t.Errorf("Expose-Headers = %q", got)
	}
}

func TestExposeWriterInterimReplyDoesNotDecide(t *testing.T) {
	w, rec := newTestWriter(true)
	w.WriteHeader(http.StatusEarlyHints)
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "" {
		t.Errorf("interim reply carried Expose-Headers %q", got)
	}
	// ReverseProxy clears the map after an interim reply.
	clear(rec.Header())
	w.WriteHeader(200)
	h := rec.Header()
	if h.Get("Access-Control-Allow-Origin") != "https://app.example.com" || h.Get("Vary") != "Origin" {
		t.Errorf("gateway headers not restored: %v", h)
	}
	if h.Get("Access-Control-Expose-Headers") != exposeHeadersUpstream {
		t.Errorf("Expose-Headers = %q", h.Get("Access-Control-Expose-Headers"))
	}
}

func TestExposeWriterImplicitStatusOnWrite(t *testing.T) {
	w, rec := newTestWriter(true)
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != exposeHeadersUpstream {
		t.Errorf("Expose-Headers = %q", got)
	}
}

func TestExposeWriterSecondWriteHeaderDoesNotRerun(t *testing.T) {
	w, rec := newTestWriter(false)
	w.WriteHeader(200)
	w.upstream.Store(true)
	w.WriteHeader(200)
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != fullExpose {
		t.Errorf("Expose-Headers changed on a second WriteHeader: %q", got)
	}
}

func TestExposeWriterVaryNotDuplicated(t *testing.T) {
	w, rec := newTestWriter(false)
	w.WriteHeader(200)
	if got := rec.Header().Values("Vary"); len(got) != 1 {
		t.Errorf("Vary = %q", got)
	}
}

// deadlineWriter records SetWriteDeadline, which exposeWriter does not
// implement, so http.ResponseController can reach it only through Unwrap.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	called bool
}

func (d *deadlineWriter) SetWriteDeadline(time.Time) error { d.called = true; return nil }

func TestExposeWriterUnwrapThroughResponseController(t *testing.T) {
	inner := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	w := newExposeWriter(inner, new(atomic.Bool))
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now()); err != nil || !inner.called {
		t.Errorf("deadline did not reach the real writer: err=%v called=%v", err, inner.called)
	}
}

func TestExposeWriterFlushReachesWriter(t *testing.T) {
	w, rec := newTestWriter(false)
	w.Flush()
	if !rec.Flushed {
		t.Error("Flush not forwarded")
	}
}
