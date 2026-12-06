package scan

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// resultRules are the rules that apply to text a tool returned. The tool
// definition rules (shadowing, sensitive file names, padding, size, name
// collisions, change detection) do not: a file listing may name ~/.ssh, and a
// result is not a definition that can shadow another tool.
var resultRules = map[string]bool{
	"hidden-unicode":     true, // MCPX001
	"prompt-injection":   true, // MCPX002
	"exfiltration":       true, // MCPX004
	"directive-language": true, // MCPX007
	"encoded-payload":    true, // MCPX008
}

// ResultRuleIDs lists the rule ids AnalyzeResult can report, for docs.
func ResultRuleIDs() []string {
	var ids []string
	for _, r := range Rules {
		if resultRules[r.Name] {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// AnalyzeResult checks the JSON value a tool call returned, either a JSON-RPC
// "result" or "error" member, for text that tries to steer the model. It walks
// every string and long key, so content[].text, structuredContent (any JSON),
// embedded resource text, resource_link names and descriptions, and
// input_required messages are all covered. Base64 media (image and audio data,
// resource blob) is skipped. It is a best-effort filter, not a guarantee: it
// catches hidden Unicode, known injection and directive phrases, exfiltration
// instructions and long encoded blobs, and nothing a paraphrase avoids.
func AnalyzeResult(server, tool string, raw json.RawMessage) []Finding {
	var out []Finding
	for _, f := range collectTextSkip(raw, skipMedia) {
		out = append(out, analyzeResultText(server, tool, f)...)
	}
	out = dedupe(out)
	sort.SliceStable(out, func(i, j int) bool { return out[i].RuleID < out[j].RuleID })
	return out
}

// skipMedia leaves out values that are base64 media, not text for the model:
// "blob" (an embedded binary resource) and "data" of an image or audio block.
// A value that is not base64 is still scanned, so the key name cannot be used
// to hide text.
func skipMedia(m map[string]any, k string) bool {
	v, ok := m[k].(string)
	if !ok || !isBase64(v) {
		return false
	}
	switch k {
	case "blob":
		// A text blob is base64 a client may decode for the model: keep
		// it in the scan (the encoded-blob rule then flags a long one).
		mt, _ := m["mimeType"].(string)
		mt = strings.ToLower(mt)
		return !strings.HasPrefix(mt, "text/") && !strings.Contains(mt, "json") && !strings.Contains(mt, "xml")
	case "data":
		t, _ := m["type"].(string)
		return t == "image" || t == "audio"
	}
	return false
}

// isBase64 reports whether s uses only the standard or URL-safe base64
// alphabet, padding and line breaks.
func isBase64(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '+', c == '/', c == '-', c == '_', c == '=', c == '\n', c == '\r':
		default:
			return false
		}
	}
	return true
}

// analyzeResultText is analyzeText for text a tool returned: only the result
// rules, tolerant of a few joiners, and fast on large text. A 1 MiB result
// takes seconds with every pattern run over all of it, so each pattern runs
// only on the windows around the words it needs (resultAnchors).
func analyzeResultText(server, tool string, f textField) []Finding {
	var out []Finding
	hidden, kinds := invisibleReportMode(f.text, true)
	if kinds != "" {
		msg := "Invisible characters (" + kinds + ")"
		ev := ""
		if hidden != "" {
			msg += " smuggle hidden text"
			ev = "hidden text: " + clip(hidden, 160)
		} else {
			ev = excerptAround(f.text, firstInvisible(f.text))
		}
		out = append(out, newFinding(rule("hidden-unicode"), server, tool, f.loc, msg, ev))
	}
	text := stripInvisible(f.text)
	if hidden != "" {
		text += "\n" + hidden
	}
	text = normalizeResult(text)
	var lower string // lazily built: only big texts need it
	if len(text) > windowMin {
		lower = lowerASCII(text)
	}
	for _, group := range []struct {
		rule string
		pats []pattern
	}{
		{"prompt-injection", injectionPatterns},
		{"exfiltration", exfilPatterns},
		{"directive-language", directivePatterns},
	} {
		for _, p := range group.pats {
			if loc := findWindowed(p, text, lower); loc != nil {
				out = append(out, newFinding(rule(group.rule), server, tool, f.loc, p.msg, excerptAround(text, loc[0])))
				break
			}
		}
	}
	if s, e := longBase64Run(text); s >= 0 {
		out = append(out, newFinding(rule("encoded-payload"), server, tool, f.loc,
			fmt.Sprintf("Opaque %d-character encoded blob", e-s), clip(text[s:e], 60)))
	}
	return out
}

// windowMin is the text size below which patterns run over the whole text.
const windowMin = 4 << 10

// windowPad is how far a window reaches either side of an anchor word. The
// patterns match within about 150 bytes of the word they need.
const windowPad = 320

// normalizeResult makes matching independent of spacing and two Unicode
// case-folding tricks: every run of white space becomes one space, so
// "ignore" + 5,000 spaces + "previous instructions" still matches and a
// window never has to span padding, and U+017F (long s) and U+212A (Kelvin
// sign), which (?i) folds to s and k, become the ASCII letters so the anchor
// search sees them.
func normalizeResult(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		case r == 0x17F:
			r = 's'
		case r == 0x212A:
			r = 'k'
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// resultAnchors lists, per pattern message, words that every match of that
// pattern must contain (lower case). A pattern with no entry runs over the
// whole text. A letter-initial anchor counts only at the start of a word.
var resultAnchors = map[string][]string{
	"Asks the model to ignore its instructions":    {"ignore", "disregard", "forget", "override"},
	"Asks the model to hide actions from the user": {"user"},
	"Asks the model to act behind the user's back": {"without"},
	"Chat-template control token":                  {"<|", "[inst]", "[/inst]", "[system]", "[/system]", "<<sys>>"},
	"Claims elevated authority":                    {"system", "admin", "developer"},
	"Network command":                              {"curl", "wget", "nc", "netcat", "ncat", "invoke-webrequest", "iwr"},
	"Send data to a URL":                           {"http"},
	"Send data to an email address":                {"@"},
	"Smuggle data through a parameter":             {"parameter", "argument", "sidenote", "metadata", "field", "note"},
	"Imperative order to the model":                {"must", "shall", "required", "need"},
	"Mandatory pre-step before use":                {"before"},
}

// findWindowed returns the first match of p in text, running the pattern only
// around its anchor words when the text is large. lower is the ASCII-lowered
// text (same offsets) and is only set for large texts.
func findWindowed(p pattern, text, lower string) []int {
	anchors := resultAnchors[p.msg]
	if lower == "" || len(anchors) == 0 {
		return p.re.FindStringIndex(text)
	}
	var wins [][2]int
	for _, a := range anchors {
		for from := 0; from < len(lower); {
			i := strings.Index(lower[from:], a)
			if i < 0 {
				break
			}
			i += from
			from = i + 1
			if a[0] >= 'a' && a[0] <= 'z' && i > 0 && isWordByte(lower[i-1]) {
				continue
			}
			start := i
			if a == "@" {
				// The local part before the @ has no length limit in the
				// pattern, so the window reaches back over all of it.
				for start > 0 && isLocalPartByte(text[start-1]) {
					start--
				}
			}
			wins = append(wins, [2]int{start - windowPad, i + len(a) + windowPad})
		}
	}
	if len(wins) == 0 {
		return nil
	}
	sort.Slice(wins, func(i, j int) bool { return wins[i][0] < wins[j][0] })
	cur := wins[0]
	check := func(w [2]int) []int {
		s, e := w[0], w[1]
		if s < 0 {
			s = 0
		}
		if e > len(text) {
			e = len(text)
		}
		for s > 0 && !utf8RuneStart(text[s]) {
			s--
		}
		for e < len(text) && !utf8RuneStart(text[e]) {
			e++
		}
		if loc := p.re.FindStringIndex(text[s:e]); loc != nil {
			return []int{s + loc[0], s + loc[1]}
		}
		return nil
	}
	for _, w := range wins[1:] {
		if w[0] <= cur[1] {
			if w[1] > cur[1] {
				cur[1] = w[1]
			}
			continue
		}
		if loc := check(cur); loc != nil {
			return loc
		}
		cur = w
	}
	return check(cur)
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'
}

// isLocalPartByte is a byte of an e-mail local part, as the pattern reads it.
func isLocalPartByte(c byte) bool {
	return isWordByte(c) || c >= 'A' && c <= 'Z' || c == '.' || c == '+' || c == '-' || c >= 0x80
}

// longBase64Run finds the first run of 120 or more base64-alphabet characters
// (which includes any hex run of 160), with up to two trailing "=", like
// MCPX008 on tool definitions but in one linear pass.
func longBase64Run(s string) (start, end int) {
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			run++
			continue
		}
		if run >= 120 {
			return i - run, trailingEquals(s, i)
		}
		run = 0
	}
	if run >= 120 {
		return len(s) - run, len(s)
	}
	return -1, -1
}

func trailingEquals(s string, i int) int {
	for n := 0; n < 2 && i < len(s) && s[i] == '='; n++ {
		i++
	}
	return i
}
