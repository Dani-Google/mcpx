// Package dlp finds and redacts secrets and card or bank numbers in the
// string values of JSON documents. Detection is deterministic: provider token
// prefixes, PEM private key headers, JWT shape and checksum-validated numbers
// (Luhn, IBAN mod 97). There is no entropy or ML rule, so it is high
// precision and, on purpose, not a complete net: encoded, split, paraphrased
// or image-borne data passes (see docs/security-model.md).
package dlp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MaxCustomRules bounds inspection.dlp.custom so the work per string stays
// bounded and metric labels cannot grow without limit.
const MaxCustomRules = 64

// Groups are the names accepted in inspection.dlp.builtin.
var Groups = []string{"private_key", "jwt", "cloud_keys", "vcs_tokens", "payment_card", "iban"}

// DefaultGroups apply when inspection.dlp.builtin is not set. payment_card and
// iban are opt-in: a checksum on a long digit string still matches about one
// in ten random numbers (order ids, timestamps), which is too noisy to
// switch on unasked.
var DefaultGroups = []string{"private_key", "jwt", "cloud_keys", "vcs_tokens"}

// CustomRule is a user-defined pattern (RE2 syntax, so matching is linear time).
type CustomRule struct {
	Name  string
	Regex string
}

type rule struct {
	id string
	re *regexp.Regexp
	// validate, when set, checks a regex match at text[start:end] and returns
	// the length of the part that counts (0: none). It may accept a shorter
	// prefix, so a card number followed by a CVV, or an IBAN followed by a
	// currency code, is still found.
	validate func(text string, start, end int) int
	// find, when set, replaces the regex as the candidate finder: it returns
	// the next candidate at or after pos (end < 0: none). The digit rules use
	// it so a failed candidate costs a constant amount, not a fresh regex search.
	find func(text string, pos int) (start, end int)
	// hints, when set, are literals of which at least one must occur in a
	// string for the regex to be tried: a substring check is far cheaper
	// than running the regex over every string.
	hints []string
}

// Scanner applies a fixed rule set. It is safe for concurrent use.
type Scanner struct {
	rules []rule
}

// Findings counts matches per rule id. It never holds the matched text.
type Findings map[string]int

// Total is the number of matches.
func (f Findings) Total() int {
	n := 0
	for _, c := range f {
		n += c
	}
	return n
}

// Merge adds o into f.
func (f Findings) Merge(o Findings) {
	for k, v := range o {
		f[k] += v
	}
}

var builtin = map[string][]rule{
	// RFC 7468 section 11 (PKCS#8 "PRIVATE KEY", "ENCRYPTED PRIVATE KEY") and
	// the traditional "RSA/EC/DSA/OPENSSH PRIVATE KEY" labels. The whole block
	// is matched when its END line is present; a header with no END line takes
	// the rest of the string, so a truncated key is not left behind.
	"private_key": {{
		id:    "private_key",
		hints: []string{"PRIVATE KEY"},
		re:    regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*)`),
	}},
	// RFC 7519: base64url header and payload are JSON objects, so both start
	// with eyJ ({"). The signature part may be empty (alg none).
	"jwt": {{
		id:    "jwt",
		hints: []string{"eyJ"},
		re:    regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`),
	}},
	// AWS IAM identifiers: AKIA is a long-term access key id, ASIA a temporary
	// (STS) one. 20 characters in total.
	"cloud_keys": {{
		id:    "aws_access_key_id",
		hints: []string{"AKIA", "ASIA"},
		re:    regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`),
	}},
	// GitHub token prefixes (docs.github.com, "About authentication to
	// GitHub"): ghp_, gho_, ghu_, ghs_, ghr_ and github_pat_. GitLab: glpat-.
	"vcs_tokens": {{
		id:    "github_token",
		hints: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re:    regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255})`),
	}, {
		id:    "gitlab_token",
		hints: []string{"glpat-"},
		re:    regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
	}},
	"payment_card": {{
		id:       "payment_card",
		re:       regexp.MustCompile(`\d(?:[ -]?\d){12,18}`), // the spec findCard follows (kept in step by TestFastPathMatchesReference)
		find:     findCard,
		validate: validCard,
	}},
	"iban": {{
		id:       "iban",
		re:       regexp.MustCompile(`[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{1,4}){3,8}`), // the spec findIBAN follows; ibanMaxLen must cover its longest match
		find:     findIBAN,
		validate: validIBAN,
	}},
}

// New builds a scanner. groups nil means DefaultGroups; an empty non-nil
// slice means no built-in rules.
func New(groups []string, custom []CustomRule) (*Scanner, error) {
	if groups == nil {
		groups = DefaultGroups
	}
	s := &Scanner{}
	seen := map[string]bool{}
	for _, g := range groups {
		rs, ok := builtin[g]
		if !ok {
			return nil, fmt.Errorf("unknown built-in rule group %q (valid: %s)", g, strings.Join(Groups, ", "))
		}
		if seen[g] {
			return nil, fmt.Errorf("built-in rule group %q is listed twice", g)
		}
		seen[g] = true
		s.rules = append(s.rules, rs...)
	}
	if len(custom) > MaxCustomRules {
		return nil, fmt.Errorf("at most %d custom rules are allowed (got %d)", MaxCustomRules, len(custom))
	}
	names := map[string]bool{}
	for _, rs := range builtin {
		for _, r := range rs {
			names[r.id] = true
		}
	}
	for _, c := range custom {
		if !nameRE.MatchString(c.Name) {
			return nil, fmt.Errorf("custom rule name %q must be 1-64 characters of a-z, 0-9, _ or -, starting with a letter or digit", c.Name)
		}
		if names[c.Name] {
			return nil, fmt.Errorf("custom rule name %q is used twice or collides with a built-in rule id", c.Name)
		}
		names[c.Name] = true
		re, err := regexp.Compile(c.Regex)
		if err != nil {
			return nil, fmt.Errorf("custom rule %q: invalid regex: %w", c.Name, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("custom rule %q: regex matches the empty string", c.Name)
		}
		s.rules = append(s.rules, rule{id: c.Name, re: re})
	}
	return s, nil
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Empty reports whether the scanner has no rules.
func (s *Scanner) Empty() bool { return len(s.rules) == 0 }

type span struct {
	start, end int
	id         string
}

// matches returns the non-overlapping matches in text, earliest first; when
// two overlap, the one that starts first (then the longer) wins.
func (s *Scanner) matches(text string) []span {
	var all []span
	for _, r := range s.rules {
		if len(r.hints) > 0 && !containsAny(text, r.hints) {
			continue
		}
		// A validator may accept less than the regex matched, so the search
		// resumes where the accepted part ends: what follows may be another match.
		for pos := 0; pos < len(text); {
			var start, end int
			if r.find != nil {
				if start, end = r.find(text, pos); end < 0 {
					break
				}
			} else {
				loc := r.re.FindStringIndex(text[pos:])
				if loc == nil {
					break
				}
				start, end = pos+loc[0], pos+loc[1]
			}
			next := end
			if r.validate != nil {
				n := r.validate(text, start, end)
				if n == 0 {
					pos = start + 1
					continue
				}
				end = start + n
				next = end
			}
			all = append(all, span{start, end, r.id})
			pos = next
		}
	}
	if len(all) < 2 {
		return all
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return all[i].end > all[j].end
	})
	out := all[:1]
	for _, sp := range all[1:] {
		if sp.start >= out[len(out)-1].end {
			out = append(out, sp)
		}
	}
	return out
}

// Scan counts the matches in text.
func (s *Scanner) Scan(text string) Findings {
	var f Findings
	for _, sp := range s.matches(text) {
		if f == nil {
			f = Findings{}
		}
		f[sp.id]++
	}
	return f
}

// Redact replaces each match with [REDACTED:<rule>].
func (s *Scanner) Redact(text string) (string, Findings) {
	ms := s.matches(text)
	if len(ms) == 0 {
		return text, nil
	}
	f := Findings{}
	var b strings.Builder
	prev := 0
	for _, sp := range ms {
		b.WriteString(text[prev:sp.start])
		b.WriteString("[REDACTED:" + sp.id + "]")
		f[sp.id]++
		prev = sp.end
	}
	b.WriteString(text[prev:])
	return b.String(), f
}

// ErrNotJSON is returned when a document is not exactly one JSON value.
var ErrNotJSON = errors.New("not a single valid JSON value")

// ScanJSON counts matches in every string value, object key and bare number of raw, after
// JSON unescaping, so escaping (A) cannot hide a match.
func (s *Scanner) ScanJSON(raw []byte) (Findings, error) {
	f := Findings{}
	_, err := walk(raw, false, func(str string, _ bool) string {
		f.Merge(s.Scan(str))
		return str
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

// RedactJSON redacts every string value, object key and bare number of raw.
// A number that matches is written as a JSON string. Redacted keys that would
// collide get "#2", "#3", ... appended, in order of appearance. The output
// keeps key order and duplicate keys; strings are re-encoded without HTML
// escaping. When nothing matches, raw is returned unchanged.
func (s *Scanner) RedactJSON(raw []byte) ([]byte, Findings, error) {
	f := Findings{}
	out, err := walk(raw, true, func(str string, number bool) string {
		if number {
			// The whole number is one unit: no digits are left beside the marker.
			ms := s.matches(str)
			if len(ms) == 0 {
				return str
			}
			f[ms[0].id]++
			return "[REDACTED:" + ms[0].id + "]"
		}
		red, ff := s.Redact(str)
		f.Merge(ff)
		return red
	})
	if err != nil {
		return nil, nil, err
	}
	if f.Total() == 0 {
		return raw, f, nil
	}
	return out, f, nil
}

// walk streams the tokens of raw, passing every string through fn. With write
// set it rebuilds the document from the (possibly changed) tokens. It is
// iterative, so nesting depth cannot exhaust the stack.
func walk(raw []byte, write bool, fn func(str string, number bool) string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	putString := func(s string) {
		enc.Encode(s) // appends a newline, trimmed below
		out.Truncate(out.Len() - 1)
	}
	type frame struct {
		obj     bool
		wantKey bool
		n       int
		keys    map[string]int // marker-like keys written so far (redact mode only)
	}
	var stack []frame
	started := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotJSON, err)
		}
		// Separator before a value or key.
		top := len(stack) - 1
		_, isDelim := tok.(json.Delim)
		closing := isDelim && (tok == json.Delim('}') || tok == json.Delim(']'))
		if top >= 0 && !closing {
			fr := &stack[top]
			if fr.obj && !fr.wantKey {
				if write {
					out.WriteByte(':')
				}
			} else {
				if fr.n > 0 && write {
					out.WriteByte(',')
				}
				fr.n++
			}
		} else if top < 0 {
			if started {
				return nil, fmt.Errorf("%w: trailing data", ErrNotJSON)
			}
			started = true
		}
		switch v := tok.(type) {
		case json.Delim:
			if closing {
				stack = stack[:top]
				if write {
					out.WriteString(v.String())
				}
				// A closed value completes a key/value pair in the parent.
				if top > 0 && stack[top-1].obj {
					stack[top-1].wantKey = true
				}
				continue
			}
			if write {
				out.WriteString(v.String())
			}
			stack = append(stack, frame{obj: v == '{', wantKey: v == '{'})
			continue
		case string:
			if top >= 0 && stack[top].obj && stack[top].wantKey {
				stack[top].wantKey = false
				if write {
					putString(uniqueKey(&stack[top].keys, v, fn(v, false)))
				} else {
					fn(v, false)
				}
				continue
			}
			if write {
				putString(fn(v, false))
			} else {
				fn(v, false)
			}
		case json.Number:
			// A number is scanned as its text. A match cannot stay a number,
			// so the redacted text is written as a JSON string.
			if red := fn(v.String(), true); write && red != v.String() {
				putString(red)
			} else if write {
				out.WriteString(v.String())
			}
		case bool:
			if write {
				fmt.Fprint(&out, v)
			}
		case nil:
			if write {
				out.WriteString("null")
			}
		}
		if top >= 0 && stack[top].obj {
			stack[top].wantKey = true
		}
	}
	if len(stack) != 0 || !started {
		return nil, fmt.Errorf("%w: incomplete", ErrNotJSON)
	}
	return out.Bytes(), nil
}

// uniqueKey records the key that is about to be written. A key that was
// changed (redacted) and is already used in the same object gets "#2", "#3",
// ... appended, so two different secret keys never merge into one. Only
// marker-like keys are remembered, which keeps the cost off objects with
// nothing to redact. Keys that were not changed are written as they are,
// duplicates included; one that equals a marker produced earlier in the same
// object stays a duplicate.
func uniqueKey(seen *map[string]int, orig, key string) string {
	if key != orig {
		if *seen == nil {
			*seen = map[string]int{}
		}
		// A per-name counter keeps this linear: restarting at #2 for every
		// key would be quadratic on an object made of secret keys.
		base := key
		next := (*seen)["\x00"+base]
		for i := max(next, 1); ; i++ {
			if i >= 2 {
				key = base + "#" + strconv.Itoa(i)
			}
			if _, dup := (*seen)[key]; !dup {
				(*seen)["\x00"+base] = i + 1
				break
			}
		}
	}
	if strings.HasPrefix(key, "[REDACTED:") {
		if *seen == nil {
			*seen = map[string]int{}
		}
		(*seen)[key] = 1
	}
	return key
}

func containsAny(text string, hints []string) bool {
	for _, h := range hints {
		if strings.Contains(text, h) {
			return true
		}
	}
	return false
}

// findCard returns the next candidate for the payment_card regex
// `\d(?:[ -]?\d){12,18}` at or after pos: 13 to 19 digits, a single space or
// dash allowed between two digits, taken greedily. Only the start of a digit
// run (or a digit after a separator) can start a card (validCard rejects the
// middle of a run), so every other position is skipped in O(1).
func findCard(text string, pos int) (int, int) {
	n := len(text)
	for i := pos; i < n; i++ {
		if !isDigit(text[i]) || (i > 0 && isDigit(text[i-1])) {
			continue
		}
		digits, j := 1, i+1
		for digits < 19 {
			if j < n && isDigit(text[j]) {
				digits++
				j++
			} else if j+1 < n && (text[j] == ' ' || text[j] == '-') && isDigit(text[j+1]) {
				digits++
				j += 2
			} else {
				break
			}
		}
		if digits >= 13 {
			return i, j
		}
	}
	return -1, -1
}

// ibanMaxLen is the longest text the IBAN regex can match: 4 characters, then
// 8 groups of an optional space and 4 characters.
const ibanMaxLen = 4 + 8*5

var ibanAnchored = regexp.MustCompile(`^[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{1,4}){3,8}`)

// findIBAN is the IBAN regex made cheap on digit-heavy text: a plain loop
// finds the next two letters and two digits, and only there is the regex run,
// on a window no longer than a match can be.
func findIBAN(text string, pos int) (int, int) {
	n := len(text)
	for i := pos; i+3 < n; i++ {
		c := text[i]
		if c < 'A' || c > 'Z' || text[i+1] < 'A' || text[i+1] > 'Z' || !isDigit(text[i+2]) || !isDigit(text[i+3]) {
			continue
		}
		w := text[i:min(n, i+ibanMaxLen)]
		if loc := ibanAnchored.FindStringIndex(w); loc != nil {
			return i, i + loc[1]
		}
	}
	return -1, -1
}

// validCard accepts the longest prefix of the candidate that is 13-19 digits,
// not all the same digit, passes the Luhn checksum (ISO/IEC 7812-1) and ends
// at a separator or the end of the candidate, never in the middle of a digit run.
func validCard(text string, start, end int) int {
	if start > 0 && isDigit(text[start-1]) {
		return 0 // the middle of a longer digit run
	}
	tail := 0 // digits in text[e:end]
	head := 0 // digits in text[start:e]
	for i := start; i < end; i++ {
		if isDigit(text[i]) {
			head++
		}
	}
	for e := end; e > start; e-- {
		if e < end && isDigit(text[e]) {
			tail++
			head--
		}
		if head < 13 {
			break // too few digits left, and it only shrinks
		}
		if e == end {
			if end < len(text) && isDigit(text[end]) {
				continue // the regex stopped inside a longer digit run
			}
		} else if text[e] != ' ' && text[e] != '-' {
			continue // cut only at a separator
		} else if tail > 4 {
			break // drop at most a short tail (a CVV, a year); it only grows
		}
		if !isDigit(text[e-1]) {
			continue
		}
		if luhnOK(text[start:e]) {
			return e - start
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// luhnOK reports whether the digits of s (anything else is skipped) are 13 to
// 19 in number, not all the same, and pass the Luhn check. It does not allocate.
func luhnOK(s string) bool {
	sum, n, same := 0, 0, true
	var last byte
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i]
		if !isDigit(c) {
			continue
		}
		if n > 0 && c != last {
			same = false
		}
		last = c
		d := int(c - '0')
		if n%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && !same && sum%10 == 0
}

// validIBAN accepts the longest prefix of the candidate that is 15-34
// characters (spaces not counted), passes the ISO 13616 mod 97 checksum and
// ends at a space or the end of the candidate.
func validIBAN(text string, start, end int) int {
	for e := end; e-start >= 15; e-- { // fewer than 15 characters cannot be an IBAN
		if e < end && text[e] != ' ' {
			continue
		}
		if ibanOK(text[start:e]) {
			return e - start
		}
	}
	return 0
}

// ibanOK checks s with its spaces ignored. It does not allocate.
func ibanOK(s string) bool {
	var buf [34]byte
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			continue
		}
		if n == len(buf) {
			return false
		}
		buf[n] = s[i]
		n++
	}
	if n < 15 {
		return false
	}
	rem := 0
	// The first four characters move to the end.
	for k := 4; k < n+4; k++ {
		c := buf[k%n]
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}
