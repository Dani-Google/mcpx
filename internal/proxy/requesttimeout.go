package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/httperr"
)

// noReplyError says an http or sse backend did not deliver its reply within
// request_timeout: no response headers (body false), or headers and then a
// plain reply whose body did not finish (body true).
type noReplyError struct {
	server  string
	timeout time.Duration
	body    bool
}

func (e *noReplyError) Error() string {
	if e.body {
		return fmt.Sprintf("reply from server %q was not complete within %s (request_timeout)", e.server, e.timeout)
	}
	return fmt.Sprintf("no reply from server %q within %s (request_timeout)", e.server, e.timeout)
}

// replyWatch applies request_timeout to one request forwarded to an http or
// sse backend (#182). The backend has that long to send its response headers.
// What happens next depends on the reply:
//
//   - An event stream (text/event-stream) is not limited further. It may stay
//     open for as long as the backend likes.
//   - Any other reply, a plain JSON one, is limited as a whole: the time left
//     after the headers is what the backend has to deliver the body.
//
// Only the time the gateway spends waiting for the backend counts. The watch
// runs while the request is sent and the headers are awaited, and after that
// only inside a Read of the body. It is paused while the gateway inspects the
// reply or writes it to the client, so a client that reads a large reply
// slowly is not taken for a slow backend.
//
// When the time runs out the request context is cancelled with a
// noReplyError as its cause, which ends the backend request.
//
// A per-request context is used rather than
// http.Transport.ResponseHeaderTimeout because that one cannot cover a body,
// is fixed per transport (a reload that changes request_timeout would need a
// new transport and connection pool, and servers without TLS settings share
// http.DefaultTransport), does not include connecting, and gives an error
// that cannot name the setting.
//
// pause and resume are called from the goroutine that serves the request
// only: ReverseProxy runs ModifyResponse and copies the body there.
type replyWatch struct {
	server  string
	timeout time.Duration
	cancel  context.CancelCauseFunc
	// timer cancels the request when the time runs out. It is stopped by
	// pause and started again by resume, so one timer serves the request.
	timer *time.Timer
	left  time.Duration // what is left of the timeout while paused
	since time.Time     // when the timer was last started
	// inBody is set once the headers have arrived: a timeout from then on
	// is a body timeout. The timer's callback reads it on its own goroutine.
	inBody  atomic.Bool
	watched bool // the reply's body is under the watch (it is not a stream)
	// broken: the body ended with an error before its first byte (the
	// backend reset the connection after the headers, for example).
	broken bool
	// counted: a backend failure was already counted for this request (its
	// 5xx status, or its body), so it must not be counted again. probe: the
	// request probed a half-open circuit and was recorded as a success. Both
	// are for Gateway.bodyFailed.
	counted, probe bool
	// onBodyTimeout counts a body that ran out of time as a backend failure.
	// A header timeout reaches the proxy's ErrorHandler, which counts it.
	onBodyTimeout func()
	// onBodyEnd, when set by modifyResponse, is called once, when the reader
	// has been given the end of the body.
	onBodyEnd func()
	ended     bool // onBodyEnd has had its chance
}

// awaitReply starts the watch and returns the context for the backend
// request. The time counts from here, so it includes connecting to the
// backend and sending the request. The caller must call stop when the request
// is over.
func awaitReply(ctx context.Context, info *reqInfo, timeout time.Duration, onBodyTimeout func()) (_ context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	w := &replyWatch{server: info.server, timeout: timeout, cancel: cancel, left: timeout, since: time.Now(), onBodyTimeout: onBodyTimeout}
	w.timer = time.AfterFunc(timeout, func() { cancel(w.err(w.inBody.Load())) })
	info.reply = w
	return ctx, func() {
		w.timer.Stop()
		cancel(nil)
	}
}

func (w *replyWatch) err(body bool) *noReplyError {
	return &noReplyError{server: w.server, timeout: w.timeout, body: body}
}

// pause stops the clock. It reports false when the time had already run out.
func (w *replyWatch) pause() bool {
	if !w.timer.Stop() {
		return false
	}
	w.left -= time.Since(w.since)
	return true
}

// resume starts the clock again with what is left. It reports false, and
// cancels the request, when nothing is left. It is only called after pause
// reported true, so the timer is stopped and its callback is not running.
func (w *replyWatch) resume() bool {
	if w.left <= 0 {
		w.cancel(w.err(true))
		return false
	}
	w.since = time.Now()
	w.timer.Reset(w.left)
	return true
}

// started is called by modifyResponse when the response headers arrive. It
// returns the timeout error if they came too late: the request context is
// cancelled then (or about to be) and the body cannot be read, so the client
// gets the timeout answer and not a cut reply. Otherwise the clock is paused.
// For a reply that is not an event stream the body is wrapped, so that the
// rest of the time applies to reading it, and its first byte is awaited.
func (w *replyWatch) started(resp *http.Response) error {
	if !w.pause() {
		return w.err(false)
	}
	w.inBody.Store(true)
	if isEventStream(resp.Header.Get("Content-Type")) || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	w.watched = true
	wb := &watchedBody{rc: resp.Body, w: w}
	// Wait for the first byte of the body here, before the proxy passes the
	// status line on. A backend that sends its headers and then nothing is
	// answered with the same 502 as one that sends nothing at all; without
	// this the client would get a cut connection. Any other outcome (data,
	// an empty body, a read error) is left for whoever reads the body next.
	br := bufio.NewReader(wb)
	if _, err := br.Peek(1); err != nil {
		if wb.err != nil {
			return wb.err // ReverseProxy closes resp.Body
		}
		w.broken = err != io.EOF
	}
	resp.Body = &peekedBody{br: br, wb: wb}
	return nil
}

// bodyEnded calls onBodyEnd, once.
func (w *replyWatch) bodyEnded() {
	if w.ended {
		return
	}
	w.ended = true
	if w.onBodyEnd != nil {
		w.onBodyEnd()
	}
}

// watchedBody runs the watch's clock while a Read of a plain reply's body is
// waiting for the backend.
type watchedBody struct {
	rc   io.ReadCloser
	w    *replyWatch
	done bool  // the body ended (EOF or an error): the clock stays stopped
	err  error // the timeout, once it has happened
}

func (b *watchedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.done {
		return b.rc.Read(p)
	}
	if !b.w.resume() {
		return 0, b.timedOut()
	}
	n, err := b.rc.Read(p)
	if !b.w.pause() {
		// The time ran out during this Read. The context is cancelled, so
		// nothing more can be read; what this Read returned is dropped with
		// the rest.
		return 0, b.timedOut()
	}
	if err != nil {
		b.done = true
	}
	return n, err
}

func (b *watchedBody) timedOut() error {
	b.done = true
	b.err = b.w.err(true)
	if b.w.onBodyTimeout != nil {
		b.w.onBodyTimeout()
	}
	return b.err
}

// Close only closes the body. It may be called from another goroutine while
// a Read is waiting (the inspection timeout does that to unblock the Read),
// so it must not touch the watch; the Read that returns stops the clock.
func (b *watchedBody) Close() error { return b.rc.Close() }

// peekedBody is what started puts in place of a plain reply's body: the
// watched body behind the buffer its first byte was read into. It tells the
// watch when its reader has been given the end of the body. bufio hands out
// an error only after all the data before it, so everything above (the size
// limits, inspection) has seen the whole body by then; a reply that is cut
// for its size or runs out of time never gets that far.
type peekedBody struct {
	br *bufio.Reader
	wb *watchedBody
}

func (b *peekedBody) Read(p []byte) (int, error) {
	n, err := b.br.Read(p)
	if err == io.EOF {
		b.wb.w.bodyEnded()
	}
	return n, err
}

func (b *peekedBody) Close() error { return b.wb.Close() }

// noReply returns the noReplyError behind a failed backend request, or nil
// when it failed for another reason (the backend is down, the client left).
func noReply(ctx context.Context, err error) *noReplyError {
	var nr *noReplyError
	if errors.As(err, &nr) || errors.As(context.Cause(ctx), &nr) {
		return nr
	}
	return nil
}

// writeNoReply answers 502: a JSON-RPC error with the request's id when the
// request was a JSON-RPC message, the plain error envelope otherwise.
func writeNoReply(w http.ResponseWriter, r *http.Request, nr *noReplyError) {
	msg := "upstream error: " + nr.Error()
	info, _ := r.Context().Value(ctxKeyReqInfo).(*reqInfo)
	if info == nil || info.method == "" {
		httperr.Write(w, http.StatusBadGateway, httperr.CodeUpstreamError, msg)
		return
	}
	id := bytes.TrimSpace(info.id)
	if len(id) == 0 || !validRequestID(id) {
		id = nil
	}
	writeRawRPCError(w, http.StatusBadGateway, id, -32000, msg)
}
