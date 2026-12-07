// Package integrity implements tool-schema pinning for the MCP gateway.
//
// On the first tools/list response from a backend, the gateway records a
// SHA-256 hash of each tool's full schema (name, description, and input
// schema). On subsequent responses, any tool whose schema differs from its
// pinned baseline is reported as a violation. This deterministically detects
// "rug-pull" tool mutation (post-approval definition changes), cross-server shadowing, and
// full-schema poisoning — attacks where a server silently changes a tool the
// client already approved. See https://github.com/rohitgollarahalli/mcpx ROADMAP.
//
// Hashing the entire tool object (not just the description) is deliberate:
// poisoning payloads have been demonstrated in parameter names, enums, and
// defaults, so any change to the advertised contract is worth flagging.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"

	"github.com/rohitgollarahalli/mcpx/internal/mcp"
)

// Mode controls how the gateway reacts to a tool-schema change.
type Mode string

const (
	// ModeOff disables pinning entirely (no hashing, no overhead).
	ModeOff Mode = "off"
	// ModeWarn records baselines and reports violations but lets the
	// changed tool through unchanged.
	ModeWarn Mode = "warn"
	// ModeEnforce reports violations, drops the changed tool from the
	// advertised list and refuses tools/call to a changed or never-pinned tool.
	ModeEnforce Mode = "enforce"
)

// ParseMode maps a config string to a Mode, defaulting to ModeOff for empty
// or unrecognized values.
func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeWarn:
		return ModeWarn
	case ModeEnforce:
		return ModeEnforce
	default:
		return ModeOff
	}
}

// Violation describes a tool whose schema changed since it was first pinned.
type Violation struct {
	Server  string
	Tool    string
	OldHash string
	NewHash string
}

// Store holds the pinned baseline hashes. It is safe for concurrent use and is
// intended to be created once and shared across config hot-reloads so the
// baseline survives reloads (mirroring the metrics collector).
type Store struct {
	mu   sync.Mutex
	pins map[string]string // key: server + "\x00" + tool -> schema hash
	bad  map[string]bool   // tools whose latest tools/list entry differs from the pin
	// listed holds the tools the server's latest complete tools/list
	// advertised (plus those of a pagination chain still in progress). A
	// pin outside it keeps its hash, so a tool that comes back changed is
	// still caught, but the tool is not callable.
	listed map[string]bool
	// chains holds the names seen so far in unfinished paginated lists,
	// keyed by server and the cursor that continues the chain.
	chains map[string]chain
	seq    uint64
	mode   Mode
}

// chain is the set of names seen so far in an unfinished paginated list.
type chain struct {
	names map[string]bool
	seq   uint64 // creation order, for evicting the oldest
}

// maxChains bounds the unfinished paginated lists remembered per server.
const maxChains = 64

// InvalidCursor stands for a cursor that is present but not a string. A page
// carrying it, or answering a request that carried it, is of unknown place in
// its list, so it can add tools but never remove any.
const InvalidCursor = "\x00invalid"

// NewStore returns a Store operating in the given mode.
func NewStore(mode Mode) *Store {
	return &Store{pins: make(map[string]string), bad: make(map[string]bool),
		listed: make(map[string]bool), chains: make(map[string]chain), mode: mode}
}

// Mode reports the store's configured mode.
func (s *Store) Mode() Mode { return s.mode }

// Enabled reports whether pinning is active (warn or enforce).
func (s *Store) Enabled() bool { return s.mode == ModeWarn || s.mode == ModeEnforce }

func key(server, tool string) string { return server + "\x00" + tool }

// Check hashes each tool's full schema and compares it against the pinned
// baseline for the given server. Tools seen for the first time are recorded
// silently and are not violations. Tools whose schema differs from the
// baseline are returned as violations; the original baseline is retained so a
// persistent mutation keeps being reported rather than silently re-pinned.
func (s *Store) Check(server string, tools []json.RawMessage) []Violation {
	return s.CheckPage(server, tools, "", "")
}

// CheckPage is Check for one page of a possibly paginated tools/list. cursor
// is the request's cursor ("" for the first page) and next is the reply's
// nextCursor ("" for the last page). A tool counts as removed only once the
// whole list is known: the tools a server leaves out of its new list stop
// being callable (CheckCall reports CallUnpinned) when the last page of a
// chain that started at the first page arrives, never on a partial page. The
// removed tool keeps its pinned hash, so it is still caught if it returns
// changed.
func (s *Store) CheckPage(server string, tools []json.RawMessage, cursor, next string) []Violation {
	if !s.Enabled() {
		return nil
	}
	var violations []Violation
	s.mu.Lock()
	defer s.mu.Unlock()
	// A tool is violating after this list if any entry for it differs from
	// its pin (a list that repeats a name must not let a clean copy hide a
	// changed one), and clean again only if every entry matches.
	seen := make(map[string]bool, len(tools))
	for _, raw := range tools {
		name := mcp.ToolName(raw)
		h := canonicalHash(raw)
		k := key(server, name)
		old, ok := s.pins[k]
		if !ok {
			s.pins[k] = h
			seen[k] = seen[k] || false
			continue
		}
		if old != h {
			violations = append(violations, Violation{Server: server, Tool: name, OldHash: old, NewHash: h})
			seen[k] = true
		} else if _, ok := seen[k]; !ok {
			seen[k] = false
		}
	}
	for k, isBad := range seen {
		if isBad {
			s.bad[k] = true
		} else {
			delete(s.bad, k)
		}
	}
	s.recordListed(server, seen, cursor, next)
	return violations
}

// recordListed updates the set of callable tools after one page. Callers hold
// s.mu. A chain is tracked by the cursor that continues it; a page whose
// cursor is unknown (the gateway restarted, or the chain was evicted) can add
// tools but never remove any, because the earlier pages are not known.
func (s *Store) recordListed(server string, page map[string]bool, cursor, next string) {
	names := make(map[string]bool, len(page))
	for k := range page {
		names[k] = true
	}
	known := cursor == ""
	if cursor != "" {
		ck := key(server, cursor)
		if prev, ok := s.chains[ck]; ok {
			known = true
			for k := range prev.names {
				names[k] = true
			}
			delete(s.chains, ck)
		}
	}
	if cursor == InvalidCursor {
		known = false
	}
	if next != "" && next != InvalidCursor && known {
		s.addChain(server, next, names)
	}
	if next == "" && known {
		// The list is complete: chains left over from earlier lists are stale.
		s.dropChains(server)
		prefix := server + "\x00"
		for k := range s.listed {
			if strings.HasPrefix(k, prefix) && !names[k] {
				delete(s.listed, k)
			}
		}
	}
	for k := range names {
		s.listed[k] = true
	}
}

// CallStatus is the integrity verdict on a tools/call.
type CallStatus int

const (
	// CallOK: the tool is pinned and its latest advertised schema matches the
	// pin, or pinning is not in enforce mode.
	CallOK CallStatus = iota
	// CallMutated: the tool's latest advertised schema differs from its pin.
	CallMutated
	// CallUnpinned: the gateway has never seen this exact tool name in a
	// tools/list reply from the server (including: no tools/list yet).
	CallUnpinned
)

// CheckCall decides whether a tools/call may be forwarded. Only enforce mode
// ever refuses. A call is refused when the tool is not pinned (never listed,
// renamed, left out of the latest complete tools/list, or spelled differently,
// since names match exactly) or its latest advertised schema differs from the
// pin. The verdict reflects the most recent tools/list the gateway saw: a
// backend that changes a tool and is never listed again is not detected.
func (s *Store) CheckCall(server, tool string) CallStatus {
	if s.mode != ModeEnforce {
		return CallOK
	}
	k := key(server, tool)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pins[k]; !ok || !s.listed[k] {
		return CallUnpinned
	}
	if s.bad[k] {
		return CallMutated
	}
	return CallOK
}

// Listed reports whether the server's latest tools/list advertised the tool.
// It is false for every name when pinning is off. The gateway uses it to keep
// client-chosen tool names out of metric labels.
func (s *Store) Listed(server, tool string) bool {
	if !s.Enabled() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listed[key(server, tool)]
}

// Hash returns the canonical SHA-256 of a tool definition: the same value the
// gateway pins, independent of key order and whitespace. It lets other
// components (such as `mcpx scan` baselines) compare tools consistently.
func Hash(raw json.RawMessage) string { return canonicalHash(raw) }

// canonicalHash returns a stable SHA-256 over a tool's JSON, independent of
// key ordering or insignificant whitespace. json.Marshal sorts object keys, so
// decoding to any and re-encoding yields a canonical form. Invalid JSON hashes
// to the hash of the raw bytes (still deterministic, still change-detecting).
func canonicalHash(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err == nil {
		if b, err := json.Marshal(v); err == nil {
			sum := sha256.Sum256(b)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// addChain remembers an unfinished list under the cursor that continues it.
// When the server already has maxChains, the oldest one is evicted.
func (s *Store) addChain(server, next string, names map[string]bool) {
	prefix := server + "\x00"
	n, oldest, oldestKey := 0, uint64(0), ""
	for k, c := range s.chains {
		if strings.HasPrefix(k, prefix) {
			if n == 0 || c.seq < oldest {
				oldest, oldestKey = c.seq, k
			}
			n++
		}
	}
	if n >= maxChains {
		delete(s.chains, oldestKey)
	}
	s.seq++
	s.chains[key(server, next)] = chain{names: names, seq: s.seq}
}

func (s *Store) dropChains(server string) {
	prefix := server + "\x00"
	for k := range s.chains {
		if strings.HasPrefix(k, prefix) {
			delete(s.chains, k)
		}
	}
}
