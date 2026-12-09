// Package stdio bridges HTTP JSON-RPC requests onto local MCP servers that
// speak the stdio transport (newline-delimited JSON-RPC over stdin/stdout).
//
// Each configured stdio server gets one shared child process, spawned lazily
// on first use and respawned on demand if it exits. Because many gateway
// clients funnel into a single child, the MCP initialize handshake is
// performed once and cached: later initialize requests are answered from the
// cache, and the handshake is replayed automatically when a crashed child is
// respawned so existing client sessions keep working.
//
// Request IDs are rewritten to gateway-internal sequence numbers on the way
// in and restored on the way out, so concurrent clients can never collide.
// Server-initiated messages (sampling requests, log notifications) have no
// addressable client on a shared HTTP gateway and are dropped with a log
// line.
package stdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

const (
	defaultRequestTimeout = 30 * time.Second
	// respawnBackoff is the minimum gap between spawn attempts, so a child
	// that dies instantly cannot trigger a spawn storm.
	respawnBackoff = time.Second
	// defaultMaxLineBytes bounds a single JSON-RPC message read from the
	// child unless Config.MaxLineBytes says otherwise.
	defaultMaxLineBytes = 16 << 20
	// initReplayTimeout bounds the re-handshake performed after a respawn.
	initReplayTimeout = 10 * time.Second
	// shutdownGrace is how long Close waits for a child to exit after its
	// stdin closes before killing it.
	shutdownGrace = 3 * time.Second
)

// ErrReplyTooLarge is returned by Call when the child's reply passed
// Config.MaxLineBytes and the line could be matched to the call it answers
// (it was the only call in flight). With several calls in flight the line
// cannot be matched, since it is never parsed, and every call gets a plain
// error that says so instead.
var ErrReplyTooLarge = errors.New("backend reply exceeds the size limit")

// Config describes how to spawn and talk to a stdio MCP server.
type Config struct {
	Command string
	Args    []string
	Env     map[string]string // set in the child; overrides inherited values
	// CleanEnv starts the child from a minimal environment (see BaseEnvNames
	// and EnvAllow) instead of the gateway's whole environment.
	CleanEnv bool
	// EnvAllow names extra variables copied from the gateway's environment
	// when CleanEnv is set. Ignored otherwise.
	EnvAllow       []string
	Dir            string
	RequestTimeout time.Duration // per-request reply deadline (default 30s)
	// MaxLineBytes caps one JSON-RPC message from the child (default 16 MiB).
	// A longer message fails the waiting calls and the child is killed (it
	// is respawned on the next call).
	MaxLineBytes int
	// LimitName is the config field to name in the error for a reply over
	// MaxLineBytes, e.g. "limits.max_response_bytes".
	LimitName string
	// Logger receives the client's own log lines; nil means slog.Default().
	// `mcpx scan` passes a warnings-only logger so a report is not preceded
	// by gateway-style INFO lines.
	Logger *slog.Logger
	// OnStderr, when set, receives each line the child writes to stderr
	// instead of it being logged. It is called from one goroutine at a time
	// per child.
	OnStderr func(line string)
	// OnInvalidJSON, when set, receives each line the child wrote to stdout
	// that is not JSON (a banner or log line), in addition to the warning
	// being logged. Only lines that are not valid JSON are reported (valid
	// JSON of the wrong shape is not). The line is untrusted and unsanitized,
	// and cut to its first 4096 bytes. It may be called from several
	// goroutines after a restart, so it must be safe for concurrent use.
	OnInvalidJSON func(line string)
}

func (c *Client) log() *slog.Logger {
	if c.cfg.Logger != nil {
		return c.cfg.Logger
	}
	return slog.Default()
}

// FromServerConfig maps a stdio server's YAML config onto a spawn Config.
func FromServerConfig(sc config.ServerConfig) Config {
	// Empty and absent are the same: otherwise a reload that only turns
	// `env_allow: []` into no key would restart a healthy child.
	if len(sc.EnvAllow) == 0 {
		sc.EnvAllow = nil
	}
	return Config{
		Command:        sc.Command,
		Args:           sc.Args,
		Env:            sc.Env,
		CleanEnv:       sc.InheritEnv != nil && !*sc.InheritEnv,
		EnvAllow:       sc.EnvAllow,
		Dir:            sc.WorkDir,
		RequestTimeout: time.Duration(sc.RequestTimeout),
	}
}

// wireMsg is a JSON-RPC message in either direction. IDs stay raw so the
// caller's exact ID (string, number, fraction) survives the round trip.
type wireMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type callResult struct {
	msg wireMsg
	err error
}

// pendingCall ties an in-flight request to the process generation that
// received it, so an exiting child fails only its own callers and never
// those already talking to its replacement.
type pendingCall struct {
	gen uint64
	ch  chan callResult
}

// Client manages one stdio MCP server child process.
type Client struct {
	name string
	cfg  Config

	seq atomic.Uint64 // internal JSON-RPC ID sequence

	// wsem (capacity 1) is held for the whole of one write to the child's
	// stdin, so lines never interleave. It is taken before mu and can be given
	// up when the caller's context ends, so a call queued behind a stuck write
	// can leave. Lock order: wsem, then mu, then pmu.
	wsem chan struct{}

	// mu guards process lifecycle and the handshake cache. It is not held
	// while a request's line is written (see sendCall), so Probe, Close and
	// the read loop never wait for a stuck write. The handshake replay after a
	// respawn is the exception: it writes with mu held, since nothing else may
	// talk to a half-initialized child.
	mu        sync.Mutex
	cmd       *exec.Cmd
	proc      *reaper // reaps cmd; the only way to kill its group
	stdin     io.WriteCloser
	exited    chan struct{} // closed when the current process exits
	gen       uint64        // bumped on every spawn
	running   bool
	closed    bool
	lastSpawn time.Time
	lastErr   error

	// closing and live let Close end a stdin write that is blocked, without
	// waiting for it (see writeLine). Close
	// sets closing and then reads live; a spawn stores live before any write
	// checks closing. So either Close sees the child's stdin and closes it, or
	// the write sees closing and is not attempted.
	closing atomic.Bool
	live    atomic.Pointer[liveStdin]

	// Cached MCP handshake: replayed to respawned children, served to
	// late-joining clients.
	initParams json.RawMessage
	initResult json.RawMessage
	initNote   []byte // compact notifications/initialized line

	pmu     sync.Mutex
	pending map[uint64]pendingCall
}

// liveStdin is the current child's stdin, for Close to reach without mu.
type liveStdin struct{ w io.Closer }

// NewClient creates a client for one stdio server. The child process is
// spawned lazily on first use.
func NewClient(name string, cfg Config) *Client {
	return &Client{name: name, cfg: cfg, wsem: make(chan struct{}, 1), pending: make(map[uint64]pendingCall)}
}

// Call forwards one JSON-RPC request (the body must carry an id) to the
// child and returns the raw JSON-RPC response with the caller's id restored.
func (c *Client) Call(ctx context.Context, body []byte) ([]byte, error) {
	var req wireMsg
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("invalid JSON-RPC request: %w", err)
	}

	// Serve repeat initialize requests from the cached handshake so any
	// number of gateway clients can share the single child process.
	if req.Method == mcp.MethodInitialize {
		c.mu.Lock()
		cached := c.initResult
		c.mu.Unlock()
		if cached != nil {
			return json.Marshal(wireMsg{JSONRPC: "2.0", ID: req.ID, Result: cached})
		}
	}

	id := c.seq.Add(1)
	origID := req.ID
	req.ID, _ = json.Marshal(id)

	ch, err := c.sendCall(ctx, req, id)
	if err != nil {
		return nil, err
	}
	defer func() {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
	}()

	timeout := c.requestTimeout()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		resp := res.msg
		resp.ID = origID
		if req.Method == mcp.MethodInitialize && resp.Error == nil && resp.Result != nil {
			c.mu.Lock()
			c.initParams = req.Params
			c.initResult = resp.Result
			c.mu.Unlock()
		}
		return json.Marshal(resp)
	case <-timer.C:
		return nil, fmt.Errorf("no reply from %q within %s", c.cfg.Command, timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Notify forwards a JSON-RPC notification (no id, no reply). Duplicate
// notifications/initialized are swallowed: the shared child has already
// completed its handshake with an earlier client.
func (c *Client) Notify(body []byte) error {
	var msg wireMsg
	if err := json.Unmarshal(body, &msg); err != nil {
		return fmt.Errorf("invalid JSON-RPC notification: %w", err)
	}
	// Re-marshaling compacts the message: client bodies may be
	// pretty-printed, and an embedded newline would break stdio framing.
	line, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if err := c.lockWrite(ctx); err != nil {
		return err
	}
	defer c.unlockWrite()
	c.mu.Lock()
	if msg.Method == mcp.MethodInitialized {
		if c.initNote != nil {
			c.mu.Unlock()
			return nil
		}
		c.initNote = line
	}
	if err := c.ensureStartedLocked(); err != nil {
		c.mu.Unlock()
		return err
	}
	stdin, proc, gen := c.stdin, c.proc, c.gen
	c.mu.Unlock()
	return c.write(ctx, stdin, proc, gen, line, c.requestTimeout())
}

// sendCall registers the pending reply slot and writes the request. Both
// happen under wsem, and the registration and the stdin it writes to are taken
// together under mu, so the registration is tied to the process generation
// that actually receives the bytes: only a spawn changes that, and a spawn
// happens only under wsem. mu itself is released before the write.
//
// A caller whose ctx ends while it waits for wsem leaves without writing
// anything. One whose ctx ends during its write stops the server (see
// writeLine), which fails the other calls in flight to it.
func (c *Client) sendCall(ctx context.Context, req wireMsg, id uint64) (chan callResult, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := c.lockWrite(ctx); err != nil {
		return nil, err
	}
	defer c.unlockWrite()
	c.mu.Lock()
	if err := c.ensureStartedLocked(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	ch := make(chan callResult, 1)
	c.pmu.Lock()
	c.pending[id] = pendingCall{gen: c.gen, ch: ch}
	c.pmu.Unlock()
	stdin, proc, gen := c.stdin, c.proc, c.gen
	c.mu.Unlock()
	if err := c.write(ctx, stdin, proc, gen, line, c.requestTimeout()); err != nil {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
		return nil, err
	}
	return ch, nil
}

// lockWrite takes wsem, or gives up when ctx ends first. A ctx that has
// already ended does not try, so it neither starts the child nor writes.
func (c *Client) lockWrite(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.wsem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) unlockWrite() { <-c.wsem }

func (c *Client) requestTimeout() time.Duration {
	if c.cfg.RequestTimeout > 0 {
		return c.cfg.RequestTimeout
	}
	return defaultRequestTimeout
}

// writeChunk is how much of a line is written to the child's stdin at a time,
// so that progress can be told apart from a stall (see writeLine).
const writeChunk = 16 << 10

// Outcomes of one writeLine, set once: whichever comes first of the write
// finishing, the stall watchdog and the caller's ctx wins.
const (
	writeRunning int32 = iota
	writeDone
	writeStalled
	writeCancelled
)

// testHookWriteFinished, when set by a test, runs after writeLine has marked
// a write finished and before it disarms the watchdog and ctx.
var testHookWriteFinished func()

// writeLine writes one line to the child's stdin. A child that has stopped
// reading its stdin blocks the write once the pipe is full, so a stalled write
// is bounded: the line goes out in chunks of writeChunk, and if the child does
// not take a further chunk within stall, it is killed and its stdin closed,
// which ends the write. Progress is counted in whole chunks, so a child that
// drains less than writeChunk per stall is killed too; one that reads slowly
// but keeps to that rate is left alone however long the whole line takes.
//
// The same happens at once when ctx ends before the write has finished. The
// kill is needed because part of the line may already be in the pipe and the
// stream is then no longer usable; a later call respawns the child. Closing
// stdin covers a descendant that still holds the read end after the kill.
//
// The caller holds wsem, so no other line is written meanwhile. mu need not be
// held: stdin and proc belong to one child, and writing to one that has since
// exited just fails.
//
// stopped reports that the child was killed here. A cancel that lands in the
// instant between the last chunk going out and the write being marked finished
// still stops the child, though it had the whole line.
func writeLine(ctx context.Context, stdin io.WriteCloser, proc *reaper, line []byte, stall time.Duration) (stopped bool, err error) {
	var state atomic.Int32
	stop := func(to int32) {
		if state.CompareAndSwap(writeRunning, to) {
			proc.killGroup()
			_ = stdin.Close()
		}
	}
	watchdog := time.AfterFunc(stall, func() { stop(writeStalled) })
	defer watchdog.Stop()
	defer context.AfterFunc(ctx, func() { stop(writeCancelled) })()
	for buf := append(line, '\n'); len(buf) > 0 && err == nil && state.Load() == writeRunning; {
		var n int
		n, err = stdin.Write(buf[:min(len(buf), writeChunk)])
		buf = buf[n:]
		if state.Load() == writeRunning {
			watchdog.Reset(stall)
		}
	}
	// Claim the outcome. If a stop got there first the child is gone, whatever
	// Write returned; if it fired just after the last chunk went through, the
	// child had in fact taken everything, but the call has failed all the same.
	state.CompareAndSwap(writeRunning, writeDone)
	if testHookWriteFinished != nil {
		testHookWriteFinished()
	}
	switch state.Load() {
	case writeStalled:
		return true, fmt.Errorf("the server took no further %d KiB of input from its stdin within %s and was stopped", writeChunk>>10, stall)
	case writeCancelled:
		return true, fmt.Errorf("the request was cancelled while it was being written, and the server, left with part of it, was stopped: %w", ctx.Err())
	}
	return false, err
}

// write runs writeLine for a request written without mu, and records a failure
// as the server's last error if that server is still the current one. When
// writeLine stopped the server, it is also marked as not running here, before
// wsem is released: the next call queued on wsem then starts a fresh server (or
// reports this error during the respawn backoff) instead of writing to the
// stopped one's closed stdin before the read loop has noticed the exit.
func (c *Client) write(ctx context.Context, stdin io.WriteCloser, proc *reaper, gen uint64, line []byte, stall time.Duration) error {
	if c.closing.Load() {
		return errors.New("stdio client closed")
	}
	// A ctx that ended while the child was being started (and its handshake
	// replayed) has nothing written yet: leave the child alone.
	if err := ctx.Err(); err != nil {
		return err
	}
	if stopped, err := writeLine(ctx, stdin, proc, line, stall); err != nil {
		c.mu.Lock()
		if c.gen == gen {
			c.lastErr = err
			if stopped {
				c.running = false
				c.stdin = nil
			}
		}
		c.mu.Unlock()
		return fmt.Errorf("writing to %q: %w", c.cfg.Command, err)
	}
	return nil
}

// writeLocked writes to the current child with mu held; only the handshake
// replay uses it.
func (c *Client) writeLocked(line []byte, stall time.Duration) error {
	if c.closing.Load() {
		return errors.New("stdio client closed")
	}
	if _, err := writeLine(context.Background(), c.stdin, c.proc, line, stall); err != nil {
		c.lastErr = err
		return fmt.Errorf("writing to %q: %w", c.cfg.Command, err)
	}
	return nil
}

func (c *Client) ensureStartedLocked() error {
	if c.closed || c.closing.Load() {
		return errors.New("stdio client closed")
	}
	if c.running {
		return nil
	}
	if time.Since(c.lastSpawn) < respawnBackoff {
		if c.lastErr != nil {
			return fmt.Errorf("backend %q restarting: %w", c.name, c.lastErr)
		}
		return fmt.Errorf("backend %q restarting", c.name)
	}
	c.lastSpawn = time.Now()

	cmd := exec.Command(c.cfg.Command, c.cfg.Args...) //nolint:gosec // operator-supplied config path/command
	cmd.Dir = c.cfg.Dir
	cmd.Env = ChildEnv(c.cfg, os.Environ())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		c.lastErr = err
		return err
	}
	// The stdout and stderr pipes are owned here, not by exec: Wait does not
	// touch them, so the readers can take what the child wrote before exiting
	// even after the process is reaped, and a grandchild holding a write end
	// open cannot stall the exit path.
	stdout, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		c.lastErr = err
		return err
	}
	stderr, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stdoutW.Close()
		c.lastErr = err
		return err
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	setProcessGroup(cmd)
	err = cmd.Start()
	_ = stdoutW.Close() // the child has its own copy
	_ = stderrW.Close()
	if err != nil {
		_ = stdout.Close()
		_ = stderr.Close()
		c.lastErr = err
		return fmt.Errorf("starting %q: %w", c.cfg.Command, err)
	}

	c.cmd = cmd
	c.proc = newReaper(cmd)
	c.stdin = stdin
	c.live.Store(&liveStdin{w: stdin})
	c.exited = make(chan struct{})
	c.gen++
	c.running = true
	c.lastErr = nil
	c.log().Info("stdio backend started", "server", c.name, "command", c.cfg.Command, "pid", cmd.Process.Pid)

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		c.drainStderr(stderr)
	}()
	go c.readLoop(c.proc, stdout, c.gen, c.exited, stderr, drained)

	// A respawned child has lost the handshake the clients already
	// performed; replay it so their sessions keep working.
	if c.initParams != nil {
		if err := c.replayInitLocked(); err != nil {
			c.log().Warn("stdio handshake replay failed", "server", c.name, "error", err)
		}
	}
	return nil
}

// replayInitLocked re-runs the cached initialize handshake against a fresh
// child. It holds mu for the duration on purpose: nothing else may talk to a
// half-initialized process. Replies arrive via the read loop, which only
// touches pmu, so waiting here cannot deadlock.
func (c *Client) replayInitLocked() error {
	id := c.seq.Add(1)
	rawID, _ := json.Marshal(id)
	line, err := json.Marshal(wireMsg{JSONRPC: "2.0", ID: rawID, Method: mcp.MethodInitialize, Params: c.initParams})
	if err != nil {
		return err
	}
	ch := make(chan callResult, 1)
	c.pmu.Lock()
	c.pending[id] = pendingCall{gen: c.gen, ch: ch}
	c.pmu.Unlock()
	defer func() {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
	}()
	if err := c.writeLocked(line, initReplayTimeout); err != nil {
		return err
	}
	timer := time.NewTimer(initReplayTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			return res.err
		}
		if res.msg.Error != nil {
			return fmt.Errorf("initialize rejected: %s", res.msg.Error)
		}
		c.initResult = res.msg.Result
	case <-timer.C:
		return errors.New("initialize replay timed out")
	}
	if c.initNote != nil {
		return c.writeLocked(c.initNote, initReplayTimeout)
	}
	return nil
}

// readLoop delivers child responses to their waiting callers until the
// child's stdout closes or, if a grandchild keeps it open, until shortly after
// the child exits. It then reaps the process and fails its stragglers.
func (c *Client) readLoop(proc *reaper, stdoutFile *os.File, gen uint64, exited chan struct{}, stderr *os.File, drained <-chan struct{}) {
	cmd := proc.cmd
	// Reap the process as soon as it exits, independently of stdout: a
	// grandchild that inherited the pipe would otherwise hold EOF back for as
	// long as it lives. What the child wrote before exiting is already in the
	// pipe, so the reader keeps going while data arrives and is only cut off
	// once the pipe has been idle for a grace period (see exitReader).
	stdout := &exitReader{f: stdoutFile}
	waited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = proc.wait()
		stdout.markExited()
		close(waited)
	}()
	sc := bufio.NewScanner(stdout)
	maxLine := c.cfg.MaxLineBytes
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	// Scanner needs room for the delimiter beyond the largest message.
	sc.Buffer(make([]byte, 0, min(64*1024, maxLine)), maxLine+1)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var msg wireMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			c.log().Warn("stdio backend sent invalid JSON", "server", c.name, "error", err)
			if c.cfg.OnInvalidJSON != nil && !json.Valid(line) {
				c.cfg.OnInvalidJSON(string(line[:min(len(line), 4096)]))
			}
			continue
		}
		if msg.Method != "" {
			// Server-initiated requests and notifications (sampling,
			// progress, logging) have no addressable client here.
			c.log().Debug("dropping server-initiated stdio message", "server", c.name, "method", msg.Method)
			continue
		}
		var id uint64
		if err := json.Unmarshal(msg.ID, &id); err != nil {
			c.log().Warn("stdio backend reply has unknown id", "server", c.name, "id", string(msg.ID))
			continue
		}
		c.pmu.Lock()
		pc, ok := c.pending[id]
		if ok {
			delete(c.pending, id)
		}
		c.pmu.Unlock()
		if ok {
			pc.ch <- callResult{msg: msg}
		}
	}
	failure := errors.New("backend process exited before replying")
	tooLong := false
	if scErr := sc.Err(); errors.Is(scErr, bufio.ErrTooLong) {
		// The child is still alive but its stream is no longer parseable.
		// Kill it, otherwise Wait would block until it exits by itself.
		tooLong = true
		c.log().Warn("stdio backend reply over the size limit", "server", c.name, "limit", maxLine)
		proc.killGroup()
	}
	<-waited
	err := waitErr
	// Closing releases the read end. Where a read deadline is unsupported
	// (os.Pipe on Windows returns ErrNoDeadline, which arm ignores) a blocked
	// read stays stuck until the last holder of the pipe exits, so the #161
	// hang is NOT fixed there, and grandchildren are not killed there.
	_ = stdoutFile.Close()
	finishStderr(stderr, drained)

	c.mu.Lock()
	// A child that a write already stopped (see write) keeps the error that
	// says why, rather than "signal: killed".
	if c.cmd == cmd && c.running {
		c.running = false
		c.stdin = nil
		if err != nil {
			c.lastErr = err
		} else {
			c.lastErr = errors.New("process exited")
		}
	}
	closed := c.closed
	c.mu.Unlock()
	close(exited)

	if !closed {
		c.log().Warn("stdio backend exited", "server", c.name, "command", c.cfg.Command, "error", err)
	}
	// Fail callers still waiting on this generation; newer generations'
	// callers are untouched.
	c.pmu.Lock()
	inFlight := 0
	for _, pc := range c.pending {
		if pc.gen == gen {
			inFlight++
		}
	}
	if tooLong {
		name := c.cfg.LimitName
		if name == "" {
			name = "the reply size limit"
		}
		if inFlight == 1 {
			failure = fmt.Errorf("%w (%s): over %d bytes; the backend was stopped", ErrReplyTooLarge, name, maxLine)
		} else {
			failure = fmt.Errorf("backend stopped: it sent a reply over %s (%d bytes), which cannot be matched to one of the %d calls in flight, so all of them failed", name, maxLine, inFlight)
		}
	}
	for id, pc := range c.pending {
		if pc.gen == gen {
			delete(c.pending, id)
			pc.ch <- callResult{err: failure}
		}
	}
	c.pmu.Unlock()
}

// stdoutExitGrace is how long the stdout pipe may sit idle, after the child
// has exited, before the reader is cut off. stdoutExitCap is the most time the
// reader gets after the exit even if data keeps coming.
const (
	stdoutExitGrace = 100 * time.Millisecond
	stdoutExitCap   = 5 * time.Second
)

// exitReader reads the child's stdout. Once the child has exited it arms a
// read deadline before every Read, so only time spent waiting on an idle pipe
// counts against the grace: a slow consumer between reads cannot make an
// already-expired deadline discard data still buffered in the pipe. A grandchild
// that keeps writing is cut off at stdoutExitCap after the exit.
type exitReader struct {
	f        *os.File
	exitedAt atomic.Int64 // unix nanos of the exit; 0 while running
}

func (r *exitReader) markExited() {
	r.exitedAt.CompareAndSwap(0, time.Now().UnixNano())
	r.arm() // wake a Read already blocked
}

// arm sets the read deadline to now+grace, capped at exit+cap.
func (r *exitReader) arm() {
	at := r.exitedAt.Load()
	if at == 0 {
		return
	}
	d := time.Now().Add(stdoutExitGrace)
	if limit := time.Unix(0, at).Add(stdoutExitCap); d.After(limit) {
		d = limit
	}
	_ = r.f.SetReadDeadline(d)
}

func (r *exitReader) Read(p []byte) (int, error) {
	r.arm()
	return r.f.Read(p)
}

// stderrExitGrace bounds how long the stderr reader may keep reading after
// the child has exited. What the child wrote is already buffered in the pipe
// and is normally read in microseconds; only a grandchild that inherited stderr
// keeps the pipe open past this point. A reader stuck in a slow OnStderr for
// longer than this can lose the unread rest.
const stderrExitGrace = 100 * time.Millisecond

// stderrLineCap is the most of one stderr line that is kept; the middle of an
// over-long line is skipped and reading continues with the next line.
const stderrLineCap = 4096

// stderrLineHead is how much of the start of an over-long line is kept.
const stderrLineHead = 1024

// finishStderr gives the stderr reader a short grace after the child exited,
// then closes the read end. It never blocks for long: where read deadlines are
// unsupported (pipes on Windows) Close may not interrupt a blocked read, and the
// reader then ends by itself when the last holder of the pipe exits.
func finishStderr(r *os.File, drained <-chan struct{}) {
	wait := stderrExitGrace
	if err := r.SetReadDeadline(time.Now().Add(stderrExitGrace)); err == nil {
		// The pending read fails at the deadline, so drained closes by itself;
		// the timer is only a backstop.
		wait += time.Second
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-drained:
	case <-t.C:
	}
	_ = r.Close()
	t2 := time.NewTimer(stderrExitGrace)
	defer t2.Stop()
	select {
	case <-drained:
	case <-t2.C:
	}
}

// drainStderr reads the child's stderr line by line until EOF or error. A line
// longer than stderrLineCap keeps its first stderrLineHead bytes and its last
// stderrLineCap-stderrLineHead bytes with "..." between, and the middle is
// skipped, so memory stays bounded while later lines still reach OnStderr and
// an error printed at the end of a long line survives. A final line without a
// newline is delivered too.
func (c *Client) drainStderr(r io.Reader) {
	deliver := func(b []byte) {
		if c.cfg.OnStderr != nil {
			c.cfg.OnStderr(string(b))
			return
		}
		c.log().Info("stdio backend stderr", "server", c.name, "line", string(b))
	}
	const tailCap = stderrLineCap - stderrLineHead
	br := bufio.NewReaderSize(r, 64*1024)
	head := make([]byte, 0, stderrLineHead)
	tail := make([]byte, 0, 2*tailCap)
	cut := false
	for {
		chunk, err := br.ReadSlice('\n')
		if room := stderrLineHead - len(head); room > 0 {
			n := min(room, len(chunk))
			head = append(head, chunk[:n]...)
			chunk = chunk[n:]
		}
		if len(chunk) > 0 {
			tail = append(tail, chunk...)
			if len(tail) > tailCap {
				tail = append(tail[:0], tail[len(tail)-tailCap:]...)
				cut = true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // still inside one long line
		}
		var line []byte
		if cut {
			line = append(append(append(make([]byte, 0, stderrLineCap+8), head...), " ... "...), trimEOL(tail)...)
		} else {
			line = trimEOL(append(append(make([]byte, 0, len(head)+len(tail)), head...), tail...))
		}
		if len(line) > 0 {
			deliver(line)
		}
		head, tail, cut = head[:0], tail[:0], false
		if err != nil {
			// EOF, a read deadline or a closed pipe: nothing more to read.
			return
		}
	}
}

// trimEOL removes one trailing "\n" and then one trailing "\r".
func trimEOL(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

// Probe reports backend health for /health: a running child is healthy and
// so is an idle one that was never needed; only a child that failed to spawn
// or died reports its error (until the next request respawns it).
func (c *Client) Probe(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running || c.lastErr == nil {
		return nil
	}
	return c.lastErr
}

// Close shuts the child down: closing stdin asks a well-behaved MCP server
// to exit; one that lingers past the grace period is killed. On Linux the
// child runs in its own process group and the whole group is killed (while the
// child is still unreaped, see reaper), so grandchildren do not outlive the
// gateway. Elsewhere only the child is killed. Either way a grandchild holding
// the child's pipes cannot stall Close, and neither can a write that is blocked
// on a child that stopped reading its stdin: closing stdin here ends that write
// at once (a handshake replay blocked that way holds mu, so this comes first).
func (c *Client) Close() error {
	c.closing.Store(true)
	if l := c.live.Load(); l != nil {
		_ = l.w.Close()
	}
	c.mu.Lock()
	c.closed = true
	cmd, proc, stdin, exited, running := c.cmd, c.proc, c.stdin, c.exited, c.running
	c.mu.Unlock()
	if !running || cmd == nil {
		return nil
	}
	if stdin != nil {
		_ = stdin.Close()
	}
	select {
	case <-exited:
	case <-time.After(shutdownGrace):
		c.log().Warn("stdio backend ignored stdin close, killing", "server", c.name, "pid", cmd.Process.Pid)
		proc.killGroup()
		<-exited
	}
	return nil
}

// Manager owns the stdio clients for all configured servers. It is created
// once at startup and survives config hot-reloads, so unchanged children
// keep running across a SIGHUP.
type Manager struct {
	mu      sync.Mutex
	clients map[string]*Client
	// retiring holds one channel per client that a reload replaced or
	// removed and whose Close is still running; the channel is closed when
	// that Close returns. CloseAll waits on them so a shutdown right after a
	// reload does not leave the retired child running (issue #204).
	retiring map[chan struct{}]struct{}
}

func NewManager() *Manager {
	return &Manager{clients: make(map[string]*Client), retiring: make(map[chan struct{}]struct{})}
}

// retireLocked closes old in the background and records it so CloseAll can
// wait for it. m.mu must be held.
func (m *Manager) retireLocked(old *Client) {
	done := make(chan struct{})
	m.retiring[done] = struct{}{}
	go func() {
		_ = old.Close()
		m.mu.Lock()
		delete(m.retiring, done)
		m.mu.Unlock()
		close(done)
	}()
}

// Ensure returns the client for name, reusing the running one when the spawn
// config is unchanged and replacing it (retiring the old child) when it is.
func (m *Manager) Ensure(name string, cfg Config) *Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.clients[name]; ok {
		if reflect.DeepEqual(c.cfg, cfg) {
			return c
		}
		m.retireLocked(c)
	}
	c := NewClient(name, cfg)
	m.clients[name] = c
	return c
}

// Prune closes clients whose servers vanished from the config.
func (m *Manager) Prune(active map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, c := range m.clients {
		if !active[name] {
			m.retireLocked(c)
			delete(m.clients, name)
		}
	}
}

// CloseAll shuts down every child process, concurrently, and waits. That
// includes children a reload retired whose Close has not finished yet: each
// Close ends within shutdownGrace plus the time to reap a killed child, and
// they all run at once, so CloseAll is bounded the same way.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	clients := make([]*Client, 0, len(m.clients))
	for _, c := range m.clients {
		clients = append(clients, c)
	}
	m.clients = make(map[string]*Client)
	retiring := make([]chan struct{}, 0, len(m.retiring))
	for done := range m.retiring {
		retiring = append(retiring, done)
	}
	m.mu.Unlock()
	defer func() {
		for _, done := range retiring {
			<-done
		}
	}()

	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go func(c *Client) {
			defer wg.Done()
			_ = c.Close()
		}(c)
	}
	wg.Wait()
}

// BaseEnvNames are the variables a CleanEnv child still gets from the
// gateway, so that interpreters and package runners (npx, uvx, python) can
// find their tools and a home directory. The Windows entries are what
// processes there need to start at all.
func BaseEnvNames() []string {
	names := []string{"PATH", "HOME"}
	if runtime.GOOS == "windows" {
		names = append(names, "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
	}
	return names
}

// ChildEnv builds the child's environment from parent (os.Environ form).
// Without CleanEnv it is the whole parent environment. With it, only the
// base names and cfg.EnvAllow are kept. Entries in cfg.Env are added last
// and replace an inherited variable of the same name (case-insensitively on
// Windows). Variables unset in the parent stay unset.
func ChildEnv(cfg Config, parent []string) []string {
	// Never nil: exec treats a nil Env as "inherit everything", which would
	// defeat CleanEnv when nothing survives the filter.
	env := []string{}
	if !cfg.CleanEnv {
		env = append(env, parent...)
	} else {
		keep := map[string]bool{}
		for _, n := range append(BaseEnvNames(), cfg.EnvAllow...) {
			keep[envKey(n)] = true
		}
		for _, kv := range parent {
			name, _, ok := strings.Cut(kv, "=")
			if ok && name != "" && keep[envKey(name)] {
				env = append(env, kv)
			}
		}
	}
	keys := make([]string, 0, len(cfg.Env))
	for k := range cfg.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Drop an inherited entry with the same name so the override is
		// unambiguous whatever the platform's duplicate rule is.
		kept := env[:0]
		for _, kv := range env {
			if name, _, _ := strings.Cut(kv, "="); envKey(name) != envKey(k) {
				kept = append(kept, kv)
			}
		}
		env = append(kept, k+"="+cfg.Env[k])
	}
	return env
}

func envKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}
