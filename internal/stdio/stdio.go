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

	// mu guards process lifecycle, stdin writes, and the handshake cache.
	mu        sync.Mutex
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	exited    chan struct{} // closed when the current process exits
	gen       uint64        // bumped on every spawn
	running   bool
	closed    bool
	lastSpawn time.Time
	lastErr   error

	// Cached MCP handshake: replayed to respawned children, served to
	// late-joining clients.
	initParams json.RawMessage
	initResult json.RawMessage
	initNote   []byte // compact notifications/initialized line

	pmu     sync.Mutex
	pending map[uint64]pendingCall
}

// NewClient creates a client for one stdio server. The child process is
// spawned lazily on first use.
func NewClient(name string, cfg Config) *Client {
	return &Client{name: name, cfg: cfg, pending: make(map[uint64]pendingCall)}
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

	ch, err := c.sendCall(req, id)
	if err != nil {
		return nil, err
	}
	defer func() {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
	}()

	timeout := c.cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if msg.Method == mcp.MethodInitialized {
		if c.initNote != nil {
			return nil
		}
		c.initNote = line
	}
	if err := c.ensureStartedLocked(); err != nil {
		return err
	}
	return c.writeLocked(line)
}

// sendCall registers the pending reply slot and writes the request, both
// under mu so the registration is tied to the process generation that
// actually received the bytes.
func (c *Client) sendCall(req wireMsg, id uint64) (chan callResult, error) {
	line, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureStartedLocked(); err != nil {
		return nil, err
	}
	ch := make(chan callResult, 1)
	c.pmu.Lock()
	c.pending[id] = pendingCall{gen: c.gen, ch: ch}
	c.pmu.Unlock()
	if err := c.writeLocked(line); err != nil {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
		return nil, err
	}
	return ch, nil
}

func (c *Client) writeLocked(line []byte) error {
	if _, err := c.stdin.Write(append(line, '\n')); err != nil {
		c.lastErr = err
		return fmt.Errorf("writing to %q: %w", c.cfg.Command, err)
	}
	return nil
}

func (c *Client) ensureStartedLocked() error {
	if c.closed {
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
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		c.lastErr = err
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		c.lastErr = err
		return err
	}
	if err := cmd.Start(); err != nil {
		c.lastErr = err
		return fmt.Errorf("starting %q: %w", c.cfg.Command, err)
	}

	c.cmd = cmd
	c.stdin = stdin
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
	go c.readLoop(cmd, stdout, c.gen, c.exited, drained)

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
	if err := c.writeLocked(line); err != nil {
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
		return c.writeLocked(c.initNote)
	}
	return nil
}

// readLoop delivers child responses to their waiting callers until the
// child's stdout closes, then reaps the process and fails its stragglers.
func (c *Client) readLoop(cmd *exec.Cmd, stdout io.Reader, gen uint64, exited chan struct{}, drained <-chan struct{}) {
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
		_ = cmd.Process.Kill()
	}
	// Let the stderr reader finish before Wait closes its pipe, or the
	// child's last words (often why it died) are lost. Bounded, because a
	// grandchild may hold the pipe open.
	select {
	case <-drained:
	case <-time.After(time.Second):
	}
	err := cmd.Wait()

	c.mu.Lock()
	if c.cmd == cmd {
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

func (c *Client) drainStderr(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if c.cfg.OnStderr != nil {
			c.cfg.OnStderr(sc.Text())
			continue
		}
		c.log().Info("stdio backend stderr", "server", c.name, "line", sc.Text())
	}
	// A line over the buffer stops the scanner; keep draining so the child
	// never blocks on a full pipe.
	_, _ = io.Copy(io.Discard, r)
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
// to exit; one that lingers past the grace period is killed.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	cmd, stdin, exited, running := c.cmd, c.stdin, c.exited, c.running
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
		if err := cmd.Process.Kill(); err != nil {
			return err
		}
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
}

func NewManager() *Manager {
	return &Manager{clients: make(map[string]*Client)}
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
		go func(old *Client) { _ = old.Close() }(c)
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
			go func(old *Client) { _ = old.Close() }(c)
			delete(m.clients, name)
		}
	}
}

// CloseAll shuts down every child process, concurrently, and waits.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	clients := make([]*Client, 0, len(m.clients))
	for _, c := range m.clients {
		clients = append(clients, c)
	}
	m.clients = make(map[string]*Client)
	m.mu.Unlock()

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
