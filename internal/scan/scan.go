// Package scan implements `mcpx scan`: it finds the MCP servers configured
// in popular clients (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf,
// Gemini CLI, Cline) or in an mcpx.yaml, connects to each one, and inspects
// every tool definition for poisoning, prompt injection, hidden Unicode,
// exfiltration and shadowing attempts, and rug pulls against a baseline.
//
// The scanner only performs the MCP handshake and tools/list; it never
// calls a tool.
package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/integrity"
	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// Options configures a scan.
type Options struct {
	// Paths are config files to scan. Empty means auto-discover.
	Paths []string
	// Timeout bounds each request to a server (default 45s, generous
	// enough for `npx -y` to download a server on first run).
	Timeout time.Duration
	// Concurrency is how many servers are scanned at once (default 4).
	Concurrency int
	// Baseline, when set, is a JSON file of tool hashes. Tools seen for the
	// first time are added to it; tools whose definition changed since are
	// reported as rug pulls.
	Baseline string
	// UpdateBaseline re-pins changed tools to their current definition.
	UpdateBaseline bool
	// Limits caps what a server may send back (tool count, reply sizes).
	// The zero value means config.DefaultLimits().
	Limits config.Limits
	// CleanEnv starts every stdio server from a minimal environment (PATH,
	// HOME and the server's own env), so a scanned server cannot read the
	// scanner's variables.
	CleanEnv bool
	// Version is reported to servers as the client version.
	Version string
	// ChildStderr, if set, receives every line stdio servers write to
	// stderr, prefixed with the server name (mcpx scan --verbose). Unset,
	// those lines are hidden; the last few still explain a failed start.
	ChildStderr io.Writer
	// Progress, if set, is called as each server finishes.
	Progress func(r ServerResult)
}

// ServerResult is the outcome of scanning one server.
type ServerResult struct {
	Server
	ServerName   string            `json:"serverName,omitempty"`
	Version      string            `json:"serverVersion,omitempty"`
	Tools        []string          `json:"tools"`
	Error        string            `json:"error,omitempty"`
	Instructions string            `json:"-"`
	rawTools     []json.RawMessage // tool definitions as advertised
}

// Report is the full result of a scan.
type Report struct {
	Version         string         `json:"version"`
	Configs         []ConfigFile   `json:"configs"`
	Servers         []ServerResult `json:"servers"`
	Findings        []Finding      `json:"findings"`
	BaselineCreated bool           `json:"baselineCreated,omitempty"`
}

// Run discovers servers, fetches their tools, and analyzes them.
func Run(ctx context.Context, opts Options) (*Report, error) {
	servers, configs, err := Discover(opts.Paths)
	if err != nil {
		return nil, err
	}
	uniqueNames(servers)
	if opts.CleanEnv {
		for i := range servers {
			servers[i].CleanEnv = true
		}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 45 * time.Second
	}
	if opts.Limits == (config.Limits{}) {
		opts.Limits = config.DefaultLimits()
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}

	var childStderr io.Writer
	if opts.ChildStderr != nil {
		childStderr = &lockedWriter{w: opts.ChildStderr}
	}
	results := make([]ServerResult, len(servers))
	sem := make(chan struct{}, opts.Concurrency)
	var wg sync.WaitGroup
	var progressMu sync.Mutex
	for i, s := range servers {
		wg.Add(1)
		go func(i int, s Server) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := ServerResult{Server: s, Tools: []string{}}
			if s.Skip != "" {
				r.Error = "skipped: " + s.Skip
			} else if err := ctx.Err(); err != nil {
				// Cancelled while queued: don't start another server.
				r.Error = s.redactError(err.Error())
			} else {
				inv, err := fetch(ctx, s, opts.Timeout, opts.Version, opts.Limits, childStderr)
				if inv != nil {
					r.ServerName, r.Version, r.Instructions = inv.ServerName, inv.Version, inv.Instructions
					r.rawTools = inv.Tools
					for _, t := range inv.Tools {
						r.Tools = append(r.Tools, mcp.ToolName(t))
					}
				}
				if err != nil {
					r.Error = s.redactError(err.Error())
				}
			}
			results[i] = r
			if opts.Progress != nil {
				progressMu.Lock()
				opts.Progress(r)
				progressMu.Unlock()
			}
		}(i, s)
	}
	wg.Wait()

	rep := &Report{Version: opts.Version, Configs: configs, Servers: results}
	rep.Findings = Analyze(results)

	// A cancelled scan has cut-off results; pinning them would corrupt the
	// baseline, so leave it untouched.
	if opts.Baseline != "" && ctx.Err() == nil {
		created, changed, err := applyBaseline(opts.Baseline, results, opts.UpdateBaseline)
		if err != nil {
			return nil, err
		}
		rep.BaselineCreated = created
		rep.Findings = append(rep.Findings, changed...)
	}
	sortFindings(rep.Findings)
	return rep, nil
}

// Analyze runs every rule over the scanned servers.
func Analyze(results []ServerResult) []Finding {
	var out []Finding
	tools := map[string][]string{}
	texts := map[string]map[string]string{}
	for _, r := range results {
		found := AnalyzeInstructions(r.Name, r.Instructions)
		found = append(found, AnalyzeServer(r.Server)...)
		texts[r.Name] = map[string]string{}
		for _, raw := range r.rawTools {
			found = append(found, AnalyzeTool(r.Name, raw)...)
			name := mcp.ToolName(raw)
			tools[r.Name] = append(tools[r.Name], name)
			var t struct {
				Description string `json:"description"`
			}
			_ = json.Unmarshal(raw, &t)
			texts[r.Name][name] = stripInvisible(t.Description)
		}
		for i := range found {
			found[i].Source, found[i].Line = r.Source, r.Line
		}
		out = append(out, found...)
	}
	cross := AnalyzeCrossServer(tools, texts)
	src := map[string]ServerResult{}
	for _, r := range results {
		src[r.Name] = r
	}
	for i := range cross {
		cross[i].Source, cross[i].Line = src[cross[i].Server].Source, src[cross[i].Server].Line
	}
	out = append(out, cross...)
	sortFindings(out)
	return out
}

func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		if a.Tool != b.Tool {
			return a.Tool < b.Tool
		}
		return a.RuleID < b.RuleID
	})
}

// uniqueNames disambiguates servers that share a name across configs
// (e.g. two different "github" servers in Claude Desktop and Cursor).
func uniqueNames(servers []Server) {
	count := map[string]int{}
	for _, s := range servers {
		count[s.Name]++
	}
	used := map[string]bool{}
	for i := range servers {
		if count[servers[i].Name] < 2 {
			used[servers[i].Name] = true
			continue
		}
		base := servers[i].Name + " (" + servers[i].Client + ")"
		name := base
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s #%d", base, n)
		}
		used[name] = true
		servers[i].Name = name
	}
}

// --- baseline (rug-pull detection across scans) ------------------------------

type baselineFile struct {
	Version int                       `json:"version"`
	Servers map[string]baselineServer `json:"servers"`
}

type baselineServer struct {
	Target string            `json:"target"`
	Tools  map[string]string `json:"tools"` // tool name -> canonical SHA-256
}

// applyBaseline compares each scanned tool against the pinned hash. New
// servers and tools are pinned on first sight (trust on first use); changed
// tools become findings and keep their original pin unless update is set.
func applyBaseline(path string, results []ServerResult, update bool) (created bool, findings []Finding, err error) {
	bl := baselineFile{Version: 1, Servers: map[string]baselineServer{}}
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied baseline path
	switch {
	case errors.Is(err, fs.ErrNotExist):
		created = true
	case err != nil:
		return false, nil, fmt.Errorf("reading baseline: %w", err)
	default:
		if err := json.Unmarshal(data, &bl); err != nil {
			return false, nil, fmt.Errorf("parsing baseline %s: %w", path, err)
		}
		if bl.Servers == nil {
			bl.Servers = map[string]baselineServer{}
		}
	}

	dirty := created
	for _, r := range results {
		if r.Error != "" && len(r.rawTools) == 0 {
			continue // do not forget pins for a server that is just down
		}
		bs, ok := bl.Servers[r.Name]
		if !ok {
			bs = baselineServer{Target: r.Target(), Tools: map[string]string{}}
			dirty = true
		} else if t := r.Target(); bs.Target != t {
			// The target is only a label (never compared): rewrite an old
			// file that stored the raw args or URL.
			bs.Target = t
			dirty = true
		}
		if bs.Tools == nil {
			bs.Tools = map[string]string{}
		}
		for _, raw := range r.rawTools {
			name := mcp.ToolName(raw)
			h := integrity.Hash(raw)
			old, seen := bs.Tools[name]
			switch {
			case !seen:
				bs.Tools[name] = h
				dirty = true
			case old != h:
				msg := "Definition changed since the baseline was recorded"
				if update {
					bs.Tools[name] = h
					dirty = true
					msg += " (baseline updated)"
				}
				f := newFinding(rule("tool-changed"), r.Name, name, "definition", msg,
					"was sha256:"+old[:12]+"…, now sha256:"+h[:12]+"…")
				f.Source, f.Line = r.Source, r.Line
				findings = append(findings, f)
			}
		}
		bl.Servers[r.Name] = bs
	}
	if dirty {
		out, err := json.MarshalIndent(bl, "", "  ")
		if err != nil {
			return created, findings, err
		}
		if err := writeFileAtomic(path, append(out, '\n'), 0o644); err != nil {
			return created, findings, fmt.Errorf("writing baseline: %w", err)
		}
	}
	return created, findings, nil
}

// writeFileAtomic replaces path with data via a temporary file in the same
// directory and a rename, so a scan killed mid-write (a cancelled CI job)
// leaves either the old baseline or the new one, never a truncated file
// that silently drops the pinned tool hashes. Like os.WriteFile it follows
// a symlinked path to its target and keeps an existing file's mode (perm
// applies only to a new file). If the directory is not writable, it falls
// back to writing the file in place, as it does when the file itself can't
// be replaced.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	if fi, err := os.Stat(path); err == nil {
		perm = fi.Mode().Perm()
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if errors.Is(err, fs.ErrPermission) {
		return os.WriteFile(path, data, perm)
	}
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// The file itself can't be replaced, e.g. a single-file bind
		// mount (EBUSY): write it in place as os.WriteFile does.
		return os.WriteFile(path, data, perm)
	}
	// Persist the rename itself (best effort; unsupported on Windows).
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// lockedWriter serializes writes from servers scanned in parallel.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
