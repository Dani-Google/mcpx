package dlp

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func scanner(t *testing.T, groups []string, custom ...CustomRule) *Scanner {
	t.Helper()
	s, err := New(groups, custom)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBuiltinRules(t *testing.T) {
	all := scanner(t, Groups)
	tests := []struct {
		name, text, rule string
		hit              bool
	}{
		{"aws akia", "key AKIAIOSFODNN7EXAMPLE here", "aws_access_key_id", true},
		{"aws asia", "ASIAIOSFODNN7EXAMPLE", "aws_access_key_id", true},
		{"aws too short", "AKIAIOSFODNN7EXAM", "aws_access_key_id", false},
		{"aws lowercase", "akiaiosfodnn7example", "aws_access_key_id", false},

		{"github ghp", "ghp_" + strings.Repeat("a1B2", 9), "github_token", true},
		{"github pat", "github_pat_11ABCDEFG0abcdefghijkl_" + strings.Repeat("x", 30), "github_token", true},
		{"github too short", "ghp_abc123", "github_token", false},
		{"github prose", "the ghp_ prefix marks a classic token", "github_token", false},
		{"gitlab", "glpat-" + strings.Repeat("a", 20), "gitlab_token", true},
		{"gitlab short", "glpat-abc", "gitlab_token", false},
		{"jwt", "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "jwt", true},
		{"jwt alg none", "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.", "jwt", true},
		{"jwt near miss", "eyJhbGci.notjson.sig", "jwt", false},
		{"pem full", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE\nabc\n-----END " + "RSA PRIVATE KEY-----", "private_key", true},
		{"pem pkcs8", "-----BEGIN " + "PRIVATE KEY-----\nMIIE", "private_key", true},
		{"pem encrypted", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\nx\n-----END " + "ENCRYPTED PRIVATE KEY-----", "private_key", true},
		{"pem public is fine", "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----", "private_key", false},
		{"pem certificate is fine", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", "private_key", false},
		{"card visa test", "card 4111 1111 1111 1111 ok", "payment_card", true},
		{"card dashes", "4111-1111-1111-1111", "payment_card", true},
		{"card then cvv", "4111111111111111 123", "payment_card", true},
		{"card inside long digit run", "41111111111111111234", "payment_card", false},
		{"card after letter", "x4111111111111111", "payment_card", true},
		{"iban then currency", "IBAN DE89370400440532013000 EUR", "iban", true},
		{"iban spaced then code", "DE89 3704 0044 0532 0130 00 ABCD", "iban", true},
		{"aws after underscore", "key_AKIAIOSFODNN7EXAMPLE_x", "aws_access_key_id", true},
		{"github after underscore", "tok_ghp_" + strings.Repeat("a1B2", 9), "github_token", true},
		{"pgp private key", "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nabc\n-----END " + "PGP PRIVATE KEY BLOCK-----", "private_key", true},
		{"pgp public key", "-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----", "private_key", false},
		{"card bad luhn", "4111 1111 1111 1112", "payment_card", false},
		{"card all same", "0000000000000000", "payment_card", false},
		{"card too short", "411111111111", "payment_card", false},
		{"iban gb", "pay GB82 WEST 1234 5698 7654 32 now", "iban", true},
		{"iban compact", "DE89370400440532013000", "iban", true},
		{"iban bad checksum", "GB82 WEST 1234 5698 7654 33", "iban", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := all.Scan(tt.text)[tt.rule] > 0
			if got != tt.hit {
				t.Fatalf("Scan(%q)[%s] hit=%v, want %v (findings %v)", tt.text, tt.rule, got, tt.hit, all.Scan(tt.text))
			}
		})
	}
}

func TestSecondNumberAfterAcceptedPrefixIsFound(t *testing.T) {
	s := scanner(t, Groups)
	for in, want := range map[string]int{
		"4111111111111111 4111111111111111":             2,
		"4111 1111 1111 1111 4111 1111 1111 1111":       2,
		"DE89370400440532013000 DE89370400440532013000": 2,
		"order 41111111111111111109 shipped":            0, // Luhn-valid first 19 digits of a 20-digit run
	} {
		got := s.Scan(in)["payment_card"] + s.Scan(in)["iban"]
		if got != want {
			t.Errorf("%q: %d findings, want %d", in, got, want)
		}
	}
	out, _ := s.Redact("4111111111111111 4111111111111111")
	if strings.Contains(out, "4111") {
		t.Errorf("second card leaked: %q", out)
	}
}

func TestDefaultGroupsExcludeNumbers(t *testing.T) {
	s := scanner(t, nil)
	if n := s.Scan("4111 1111 1111 1111 DE89370400440532013000").Total(); n != 0 {
		t.Fatalf("payment_card and iban must be opt-in, got %d findings", n)
	}
	if n := s.Scan("AKIAIOSFODNN7EXAMPLE").Total(); n != 1 {
		t.Fatalf("aws key not found by default")
	}
}

func TestRedactMarker(t *testing.T) {
	s := scanner(t, nil)
	got, f := s.Redact("a AKIAIOSFODNN7EXAMPLE b")
	if got != "a [REDACTED:aws_access_key_id] b" || f["aws_access_key_id"] != 1 {
		t.Fatalf("got %q %v", got, f)
	}
	got, _ = s.Redact("k\n-----BEGIN " + "PRIVATE KEY-----\nMIIE\n-----END " + "PRIVATE KEY-----\nafter")
	if got != "k\n[REDACTED:private_key]\nafter" {
		t.Fatalf("got %q", got)
	}
}

func TestCustomRules(t *testing.T) {
	s := scanner(t, []string{}, CustomRule{"internal-id", "ACME-[0-9]{8}"})
	if got, _ := s.Redact("see ACME-12345678"); got != "see [REDACTED:internal-id]" {
		t.Fatalf("got %q", got)
	}
	bad := []CustomRule{
		{"Bad Name", "x"}, {"", "x"}, {"ok", "("}, {"ok", "a*"}, {"private_key", "x"},
	}
	for _, c := range bad {
		if _, err := New(nil, []CustomRule{c}); err == nil {
			t.Errorf("custom rule %+v accepted", c)
		}
	}
	if _, err := New(nil, []CustomRule{{"a", "x"}, {"a", "y"}}); err == nil {
		t.Error("duplicate custom name accepted")
	}
	if _, err := New([]string{"nope"}, nil); err == nil {
		t.Error("unknown group accepted")
	}
}

func TestRedactJSON(t *testing.T) {
	s := scanner(t, nil)
	in := `{"id":7,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"k=AKIAIOSFODNN7EXAMPLE <b>"}],"n":1.50,"ok":true,"z":null}}`
	out, f, err := s.RedactJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"id":7,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"k=[REDACTED:aws_access_key_id] <b>"}],"n":1.50,"ok":true,"z":null}}`
	if string(out) != want || f["aws_access_key_id"] != 1 {
		t.Fatalf("got  %s\nwant %s\nf=%v", out, want, f)
	}
}

func TestJSONEscapedSecretIsFound(t *testing.T) {
	s := scanner(t, nil)
	f, err := s.ScanJSON([]byte(`{"a":"AKIAIOSFODNN7EXAMPLE"}`))
	if err != nil || f["aws_access_key_id"] != 1 {
		t.Fatalf("f=%v err=%v", f, err)
	}
	out, _, _ := s.RedactJSON([]byte(`{"a":["x",{"b":"AKIAIOSFODNN7EXAMPLE"}]}`))
	if strings.Contains(string(out), "AKIA") || !strings.Contains(string(out), "[REDACTED:aws_access_key_id]") {
		t.Fatalf("out %s", out)
	}
}

func TestSecretInKeyAndDuplicateKeys(t *testing.T) {
	s := scanner(t, nil)
	out, f, err := s.RedactJSON([]byte(`{"AKIAIOSFODNN7EXAMPLE":1,"t":"a","t":"AKIAIOSFODNN7EXAMPLE"}`))
	if err != nil || f.Total() != 2 || strings.Contains(string(out), "AKIA") {
		t.Fatalf("out=%s f=%v err=%v", out, f, err)
	}
	if string(out) != `{"[REDACTED:aws_access_key_id]":1,"t":"a","t":"[REDACTED:aws_access_key_id]"}` {
		t.Fatalf("out=%s", out)
	}
}

func TestInvalidJSON(t *testing.T) {
	s := scanner(t, nil)
	for _, in := range []string{``, `{`, `{"a":`, `[1,2`, `{"a":1} {"b":2}`, `nope`, `{"a":1}x`} {
		if _, err := s.ScanJSON([]byte(in)); err == nil {
			t.Errorf("ScanJSON(%q) accepted", in)
		}
		if _, _, err := s.RedactJSON([]byte(in)); err == nil {
			t.Errorf("RedactJSON(%q) accepted", in)
		}
	}
}

func TestDeepNestingDoesNotOverflow(t *testing.T) {
	s := scanner(t, nil)
	deep := strings.Repeat("[", 200000) + `"AKIAIOSFODNN7EXAMPLE"` + strings.Repeat("]", 200000)
	if _, err := s.ScanJSON([]byte(deep)); err != nil {
		// Go's decoder caps nesting at 10000; an error is acceptable, a crash is not.
		t.Logf("deep nesting refused: %v", err)
	}
}

func TestRoundTripPreservesValue(t *testing.T) {
	s := scanner(t, nil)
	in := `{"a":[1,2,{"b":"x\n\"y\"é"}],"c":{"d":[]},"e":{}}`
	out, f, err := s.RedactJSON([]byte(in))
	if err != nil || f.Total() != 0 || string(out) != in {
		t.Fatalf("out=%s f=%v err=%v", out, f, err)
	}
	// Force the rewrite path with an unrelated hit and compare structure.
	in2 := `{"a":[1,2,{"b":"x\n\"y\"é"}],"c":{"d":[]},"e":{},"k":"AKIAIOSFODNN7EXAMPLE"}`
	out, _, _ = s.RedactJSON([]byte(in2))
	want := `{"a":[1,2,{"b":"x\n\"y\"é"}],"c":{"d":[]},"e":{},"k":"[REDACTED:aws_access_key_id]"}`
	if string(out) != want {
		t.Fatalf("out=%s", out)
	}
}

func BenchmarkRedactJSON1MiB(b *testing.B) {
	s, _ := New(benchGroups, nil)
	chunk := `{"type":"text","text":"Lorem ipsum dolor sit amet, order 20250101123456 shipped to 12 Main Street, call 555-0100. Status OK."},`
	var sb strings.Builder
	sb.WriteString(`{"jsonrpc":"2.0","id":1,"result":{"content":[`)
	for sb.Len() < 1<<20 {
		sb.WriteString(chunk)
	}
	sb.WriteString(`{"type":"text","text":"end"}]}}`)
	raw := []byte(sb.String())
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := s.RedactJSON(raw); err != nil {
			b.Fatal(err)
		}
	}
}

var benchGroups = DefaultGroups

func BenchmarkRedactJSON1MiBAllGroups(b *testing.B) {
	old := benchGroups
	benchGroups = Groups
	defer func() { benchGroups = old }()
	BenchmarkRedactJSON1MiB(b)
}

func TestBareNumberIsScanned(t *testing.T) {
	s := scanner(t, []string{"payment_card"})
	f, err := s.ScanJSON([]byte(`{"card":4111111111111111}`))
	if err != nil || f["payment_card"] != 1 {
		t.Fatalf("bare number card: %v %v", f, err)
	}
	f, _ = s.ScanJSON([]byte(`{"n":4111111111111112,"x":[1,2.5,-3e2]}`))
	if f.Total() != 0 {
		t.Fatalf("non-card numbers flagged: %v", f)
	}
}

func TestBareNumberIsRedactedAsString(t *testing.T) {
	s := scanner(t, []string{"payment_card"})
	out, f, err := s.RedactJSON([]byte(`{"card":4111111111111111,"ok":12,"l":[4111111111111111]}`))
	if err != nil || f["payment_card"] != 2 {
		t.Fatalf("%v %v", f, err)
	}
	want := `{"card":"[REDACTED:payment_card]","ok":12,"l":["[REDACTED:payment_card]"]}`
	if string(out) != want {
		t.Fatalf("got %s want %s", out, want)
	}
}

func TestRedactedKeysStayDistinct(t *testing.T) {
	s := scanner(t, nil)
	k := func(c string) string { return "AKIA" + "IOSFODNN7EXAMPL" + c }
	in := `{"` + k("E") + `":1,"` + k("F") + `":2,"` + k("G") + `":{"` + k("E") + `":3,"` + k("F") + `":4}}`
	out, f, err := s.RedactJSON([]byte(in))
	if err != nil || f["aws_access_key_id"] != 5 {
		t.Fatalf("%v %v", f, err)
	}
	if strings.Contains(string(out), "AKIA") {
		t.Fatalf("secret leaked: %s", out)
	}
	want := `{"[REDACTED:aws_access_key_id]":1,"[REDACTED:aws_access_key_id]#2":2,"[REDACTED:aws_access_key_id]#3":{"[REDACTED:aws_access_key_id]":3,"[REDACTED:aws_access_key_id]#2":4}}`
	if string(out) != want {
		t.Fatalf("got %s", out)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || len(m) != 3 {
		t.Fatalf("invalid or collided: %v %v", m, err)
	}
}

func TestRedactedKeyAvoidsLiteralCollision(t *testing.T) {
	s := scanner(t, nil)
	out, _, _ := s.RedactJSON([]byte(`{"[REDACTED:aws_access_key_id]":1,"AKIAIOSFODNN7EXAMPLE":2}`))
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || len(m) != 2 || strings.Contains(string(out), "AKIA") {
		t.Fatalf("%v %s", err, out)
	}
}

func TestRedactedNumberIsOneUnit(t *testing.T) {
	s := scanner(t, []string{"payment_card"})
	out, f, _ := s.RedactJSON([]byte(`{"a":4111111111111111.5,"b":-4111111111111111,"c":4111111111111111e0}`))
	if f["payment_card"] != 3 || strings.Contains(string(out), "4111") || strings.Contains(string(out), ".5") || strings.Contains(string(out), "e0") {
		t.Fatalf("%v %s", f, out)
	}
	var m map[string]string
	if err := json.Unmarshal(out, &m); err != nil || len(m) != 3 {
		t.Fatalf("%v %s", err, out)
	}
}

func TestRedactedKeyAfterSuffixedLiteral(t *testing.T) {
	s := scanner(t, nil)
	out, _, _ := s.RedactJSON([]byte(`{"[REDACTED:aws_access_key_id]":1,"[REDACTED:aws_access_key_id]#2":2,"AKIAIOSFODNN7EXAMPLE":3}`))
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || len(m) != 3 {
		t.Fatalf("%v %s", err, out)
	}
}

// TestManyRedactedKeysIsLinear redacts the same number of keys twice: as 64
// small objects, then as one object 64 times their size. Linear work takes
// about as long both ways, quadratic work up to 64 times as long for the one
// object. Both timings are about equally long, so a slow or busy machine
// affects them alike. A mildly quadratic step, cheap next to the rest of the
// work at these sizes, is not caught.
func TestManyRedactedKeysIsLinear(t *testing.T) {
	const parts, maxRatio = 64, 6
	s := scanner(t, nil)
	object := func(n int) []byte {
		var b strings.Builder
		b.WriteString("{")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"AKIA%016d":1`, i)
		}
		b.WriteString("}")
		return []byte(b.String())
	}
	redact := func(raw []byte, times int) (out []byte, d time.Duration) {
		runtime.GC() // keep earlier garbage out of the timing
		start := time.Now()
		for i := 0; i < times; i++ {
			var err error
			if out, _, err = s.RedactJSON(raw); err != nil {
				t.Fatal(err)
			}
		}
		return out, time.Since(start)
	}
	// The smaller size goes first, so that strongly quadratic code fails
	// there instead of running for minutes at the larger one.
	for _, n := range []int{8000, 64000} {
		small, large := object(n/parts), object(n)
		var out []byte
		// A noisy round is retried: it takes three slow rounds to fail, or one
		// that is far over the limit.
		for round := 1; ; round++ {
			_, base := redact(small, parts)
			base = max(base, 20*time.Millisecond) // above a coarse clock's tick
			o, d := redact(large, 1)
			out = o
			if d <= maxRatio*base {
				break
			}
			if round == 3 || d > 3*maxRatio*base {
				t.Fatalf("not linear: %d keys in %d objects took %v, in one object %v (limit %dx)", n, parts, base, d, maxRatio)
			}
		}
		var m map[string]any
		if json.Unmarshal(out, &m) != nil || len(m) != n {
			t.Fatalf("keys lost: %d of %d", len(m), n)
		}
	}
}

// BenchmarkDigitHeavy scans one JSON string made of digit groups that fail
// the checksum, the worst case for the card and IBAN rules.
func BenchmarkDigitHeavy(b *testing.B) {
	s, _ := New([]string{"payment_card", "iban"}, nil)
	for _, in := range []struct{ name, unit string }{
		{"cards", "4111111111111112 "},
		{"ones", "1"},
		{"dashes", "12-12-"},
		{"ibans", "DE89 3704 0044 0532 0130 01 "},
		{"short-digits", "1 "},
		{"short-iban", "AB12 "},
	} {
		for _, size := range []int{64 << 10, 1 << 20} {
			raw := []byte(`{"x":"` + strings.Repeat(in.unit, size/len(in.unit)) + `"}`)
			b.Run(in.name+"/"+strconv.Itoa(size>>10)+"KiB", func(b *testing.B) {
				b.SetBytes(int64(len(raw)))
				for i := 0; i < b.N; i++ {
					if _, _, err := s.RedactJSON(raw); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// refMatches is the pre-#131 candidate search (regex restarted at start+1,
// allocating validators), kept as the reference the fast path must agree with.
func refMatches(id string, text string) []span {
	re := builtin[id][0].re
	var out []span
	for pos := 0; pos < len(text); {
		loc := re.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		n := 0
		if id == "payment_card" {
			n = refValidCard(text, start, end)
		} else {
			n = refValidIBAN(text, start, end)
		}
		if n == 0 {
			pos = start + 1
			continue
		}
		out = append(out, span{start, start + n, id})
		pos = start + n
	}
	return out
}

func refDigits(s string) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			b = append(b, s[i])
		}
	}
	return string(b)
}

func refLuhn(d string) bool {
	if len(d) < 13 || len(d) > 19 || strings.Count(d, d[:1]) == len(d) {
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func refValidCard(text string, start, end int) int {
	if start > 0 && isDigit(text[start-1]) {
		return 0
	}
	for e := end; e > start; e-- {
		if e == end {
			if end < len(text) && isDigit(text[end]) {
				continue
			}
		} else if (text[e] != ' ' && text[e] != '-') || len(refDigits(text[e:end])) > 4 {
			continue
		}
		if !isDigit(text[e-1]) {
			continue
		}
		if refLuhn(refDigits(text[start:e])) {
			return e - start
		}
	}
	return 0
}

func refValidIBAN(text string, start, end int) int {
	for e := end; e > start; e-- {
		if e < end && text[e] != ' ' {
			continue
		}
		s := strings.ReplaceAll(text[start:e], " ", "")
		if len(s) < 15 || len(s) > 34 {
			continue
		}
		s = s[4:] + s[:4]
		rem, ok := 0, true
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c >= '0' && c <= '9':
				rem = (rem*10 + int(c-'0')) % 97
			case c >= 'A' && c <= 'Z':
				rem = (rem*100 + int(c-'A') + 10) % 97
			default:
				ok = false
			}
		}
		if ok && rem == 1 {
			return e - start
		}
	}
	return 0
}

// TestFastPathMatchesReference feeds random digit/letter/separator soup, with
// real card numbers and IBANs mixed in, to both implementations.
func TestFastPathMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(131))
	pieces := []string{"4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111", "5500005555555559", "DE89370400440532013000", "DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32", "123", " ", "-", "  ", "x", "AB12", "1", "0", "9", "EUR", "A", "Z9", "\n"}
	for _, id := range []string{"payment_card", "iban"} {
		s := scanner(t, []string{id})
		for n := 0; n < 20000; n++ {
			var b strings.Builder
			for k := r.Intn(12); k >= 0; k-- {
				if r.Intn(3) == 0 {
					b.WriteByte("0123456789 -AZ"[r.Intn(14)])
				} else {
					b.WriteString(pieces[r.Intn(len(pieces))])
				}
			}
			text := b.String()
			got, want := s.matches(text), refMatches(id, text)
			if len(got) != len(want) {
				t.Fatalf("%s %q: got %v want %v", id, text, got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("%s %q: got %v want %v", id, text, got, want)
				}
			}
		}
	}
}
