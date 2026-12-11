package scan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// redacted replaces every value that looks like a credential in scan output.
const redacted = "REDACTED"

// secretWords are the words that mark a name (an env variable, a flag, an
// HTTP header) as holding a credential. A name is split into words first, so
// API_KEY, --api-key and apiKey all match but --keyboard and --monkey do not.
var secretWords = map[string]bool{
	"token": true, "tokens": true, "key": true, "keys": true, "secret": true, "secrets": true,
	"password": true, "passwd": true, "passphrase": true, "pwd": true,
	"credential": true, "credentials": true, "cred": true, "creds": true,
	"auth": true, "authorization": true, "bearer": true, "cookie": true,
	"jwt": true, "pw": true, "pass": true, "apikey": true, "accesskey": true, "privatekey": true,
}

// notSecretLast are trailing words that say the name holds a location or a
// public identifier, not the credential itself (--key-file, AWS_ACCESS_KEY_ID).
// A run-together word that ends in one of them counts too (--tokenfile).
var notSecretLast = []string{"file", "path", "dir", "id", "name", "url", "uri", "type", "mode", "format", "host", "port"}

// limitWords mark a number of tokens, not a token (--max-tokens).
var limitWords = map[string]bool{
	"max": true, "min": true, "per": true, "count": true, "limit": true, "limits": true,
	"num": true, "total": true, "budget": true, "ttl": true, "timeout": true,
}

// keyPrefixes are the words that make a run-together "...key" a secret
// (apikey, accesskey). Plain "key" suffix would also hit monkey and turkey.
var keyPrefixes = []string{"api", "access", "private", "secret", "signing", "auth", "encryption", "license", "master"}

var (
	camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	nameSplit     = regexp.MustCompile(`[^A-Za-z0-9]+`)
	urlInText     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s'"]+`)
	// pairStart finds "name=", "name:", `"name":"` and `name: ` inside text.
	pairStart = regexp.MustCompile(`([A-Za-z0-9_.-]+)(["']?[ \t]*[=:][ \t]*["']?)`)
	// userinfoNoScheme finds user:password@ without a scheme (a DSN, //u:p@h).
	userinfoNoScheme = regexp.MustCompile(`(^|[\s=/,;(])([A-Za-z0-9_.~%+-]+):([^\s@/:]+)@`)
	trailingDigits   = regexp.MustCompile(`[0-9]+$`)
)

// secretWord reports whether one lower-case word is, or is made of, a
// credential word.
func secretWord(x string) bool {
	x = trailingDigits.ReplaceAllString(x, "")
	if secretWords[x] {
		return true
	}
	for _, p := range []string{"passw", "token", "secret"} {
		if strings.HasPrefix(x, p) || strings.HasSuffix(x, p) || strings.HasSuffix(x, p+"s") {
			return true
		}
	}
	for _, p := range keyPrefixes {
		if strings.HasSuffix(x, p+"key") || strings.HasSuffix(x, p+"keys") {
			return true
		}
	}
	return strings.HasSuffix(x, "pwd") || strings.HasSuffix(x, "authorization")
}

// secretName reports whether name looks like it holds a credential.
func secretName(name string) bool {
	words := nameSplit.Split(strings.ToLower(camelBoundary.ReplaceAllString(name, "$1 $2")), -1)
	var w []string
	for _, x := range words {
		if x != "" {
			w = append(w, x)
		}
	}
	if len(w) == 0 || w[0] == "no" {
		return false
	}
	last := w[len(w)-1]
	for _, n := range notSecretLast {
		if strings.HasSuffix(last, n) {
			return false
		}
	}
	for _, x := range w {
		if limitWords[x] {
			return false
		}
	}
	for _, x := range w {
		if secretWord(x) {
			return true
		}
	}
	return false
}

// redactArgs returns a copy of args that is safe to print: values of
// secret-looking NAME=VALUE pairs and flags, header values and URL
// credentials and query values are replaced with REDACTED.
func redactArgs(args []string) []string { return redactArgsFor("", args) }

// redactArgsFor is redactArgs for the args of command. The user:password form
// of -u/--user is only masked for curl-like commands: for docker or podman it
// is uid:gid and stays readable.
func redactArgsFor(command string, args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	maskNext, userNext := false, false
	for i, a := range args {
		switch {
		case userNext && strings.Contains(a, ":"):
			// curl -u user:password
			userNext = false
			out[i] = a[:strings.IndexByte(a, ':')+1] + redacted
			continue
		case maskNext && !strings.HasPrefix(a, "-"):
			out[i] = redacted
			// "--auth Bearer VALUE": the scheme word is not the secret.
			maskNext = authSchemes[strings.ToLower(a)]
			continue
		}
		maskNext, userNext = false, userFlag(command, a)
		if k := strings.IndexByte(a, '='); k > 0 && userFlag(command, a[:k]) && strings.Contains(a[k+1:], ":") {
			out[i] = a[:k+1] + a[k+1:k+1+strings.IndexByte(a[k+1:], ':')+1] + redacted
			continue
		}
		out[i] = redactArg(a)
		// "--token VALUE": the value is the next argument.
		if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") && !strings.Contains(a, ":") &&
			secretName(strings.TrimLeft(a, "-")) {
			maskNext = true
		}
	}
	return out
}

// authSchemes are the words that start an Authorization value.
var authSchemes = map[string]bool{"bearer": true, "basic": true, "token": true, "digest": true, "oauth": true}

// httpTools are the commands whose -u and --user take "user:password".
var httpTools = map[string]bool{"curl": true, "wget": true, "http": true, "https": true, "xh": true}

// userFlag reports whether flag takes a "user:password" value for command.
// --proxy-user always does; -u and --user only for an HTTP tool.
func userFlag(command, flag string) bool {
	if flag == "--proxy-user" {
		return true
	}
	if flag != "-u" && flag != "--user" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	return httpTools[strings.TrimSuffix(base, ".exe")]
}

var flagName = regexp.MustCompile(`^-*[A-Za-z0-9_.-]+$`)

// redactArg masks one argument (or any text with the same shapes): a whole
// secret-looking "--flag=value", URLs, user:password@ and every secret-looking
// name=value, name:value or "name":"value" pair inside it.
func redactArg(a string) string {
	if i := strings.IndexByte(a, '='); i > 0 && flagName.MatchString(a[:i]) && secretName(strings.TrimLeft(a[:i], "-")) &&
		(!strings.ContainsAny(a, " \t") || strings.ContainsAny(a[i+1:i+2], `"'`)) {
		return a[:i+1] + redacted
	}
	a = urlInText.ReplaceAllStringFunc(a, redactURL)
	a = userinfoNoScheme.ReplaceAllString(a, "${1}${2}:"+redacted+"@")
	return redactPairs(a, false)
}

// headerName reports whether name is an HTTP header whose whole value is a
// credential (Authorization, Proxy-Authorization, Cookie, Set-Cookie).
func headerName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasSuffix(n, "authorization") || strings.HasSuffix(n, "cookie")
}

// closeQuote returns the index of the first unescaped q in s at or after i,
// or len(s) when there is none.
func closeQuote(s string, i int, q byte) int {
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return len(s)
}

// closeBracket returns the index just after the bracket group that opens at
// i, skipping quoted strings; len(s) when it never closes.
func closeBracket(s string, i int) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			i = closeQuote(s, i+1, s[i])
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// valueEnd returns where the value that starts at i ends, and what replaces
// it. A quoted value runs to its closing quote, a [...] or {...} value to its
// closing bracket, the value of a credential header to the end of the text
// (in prose, to the next quote, bracket or line end), any other value to a
// space or separator.
func valueEnd(s string, i int, name, sep string, prose bool) (int, string) {
	if q := sep[len(sep)-1]; q == '"' || q == '\'' {
		return closeQuote(s, i, q), redacted
	}
	if s[i] == '[' || s[i] == '{' {
		return closeBracket(s, i), `"` + redacted + `"`
	}
	if headerName(name) {
		if !prose {
			return len(s), redacted
		}
		j := i
		for j < len(s) && !strings.ContainsRune(")\"'\n", rune(s[j])) {
			j++
		}
		return j, redacted
	}
	j := i
	for j < len(s) && !strings.ContainsRune(" \t\"&;,}]'", rune(s[j])) {
		j++
	}
	if sep[0] == '"' {
		// A JSON key with a bare value (123, true, null): keep it valid JSON.
		return j, `"` + redacted + `"`
	}
	return j, redacted
}

// redactPairs masks the value of every secret-looking pair in s. A value
// that is not masked is scanned too, so --env=TOKEN=x is found.
func redactPairs(s string, prose bool) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		m := pairStart.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		name, sep, sepEnd := s[pos+m[2]:pos+m[3]], s[pos+m[3]:pos+m[1]], pos+m[1]
		b.WriteString(s[pos:sepEnd])
		pos = sepEnd
		if secretName(name) && sepEnd < len(s) {
			if end, rep := valueEnd(s, sepEnd, name, sep, prose); end > sepEnd {
				b.WriteString(rep)
				pos = end
			}
		}
	}
	b.WriteString(s[pos:])
	return b.String()
}

// redactURL masks the userinfo password, the fragment and the value of every
// query parameter, keeping scheme, host, path and parameter names. It works on
// the string, not on a parsed URL, so an odd URL cannot slip through a parse
// error and the rest of the text is left exactly as written.
func redactURL(s string) string {
	sep := strings.Index(s, "://")
	if sep < 0 {
		return s
	}
	head, rest := s[:sep+3], s[sep+3:]
	var frag, query string
	hasFrag, hasQuery := false, false
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest, frag, hasFrag = rest[:i], rest[i+1:], true
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest, query, hasQuery = rest[:i], rest[i+1:], true
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		user, host := authority[:i], authority[i:]
		if j := strings.IndexByte(user, ':'); j >= 0 {
			user = user[:j+1] + redacted
		} else {
			user = redacted
		}
		authority = user + host
	}
	out := head + authority + path
	if hasQuery {
		out += "?" + redactQuery(query)
	}
	if hasFrag {
		if frag != "" {
			frag = redacted
		}
		out += "#" + frag
	}
	return out
}

// redactQuery masks every value in a query string split on & or ;.
func redactQuery(q string) string {
	var b strings.Builder
	start := 0
	for i := 0; i <= len(q); i++ {
		if i < len(q) && q[i] != '&' && q[i] != ';' {
			continue
		}
		p := q[start:i]
		if k := strings.IndexByte(p, '='); k >= 0 {
			p = p[:k+1] + redacted
		} else if p != "" {
			p = redacted
		}
		b.WriteString(p)
		if i < len(q) {
			b.WriteByte(q[i])
		}
		start = i + 1
	}
	return b.String()
}

// replaceValue replaces a known secret value in text. A long value is
// replaced wherever it appears; a short one only as a whole word, so a
// one-letter secret cannot garble the message; a value under 3 characters is
// left alone.
func replaceValue(text, v, with string) string {
	switch {
	case v == "" || v == with || len(v) < 3:
		return text
	case len(v) >= 8:
		return strings.ReplaceAll(text, v, with)
	}
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])`+regexp.QuoteMeta(v)+`($|[^A-Za-z0-9_])`).ReplaceAllString(text, "${1}"+with+"${2}")
}

// redactError masks what this server's own config can leak into text: URLs
// (net/http puts the whole URL in its errors), args, the command, secret-named
// env and header values, and credential-looking pairs in what a child wrote.
func (s Server) redactError(text string) string {
	text = urlInText.ReplaceAllStringFunc(text, redactURL)
	red := redactArgsFor(s.Command, s.Args)
	for i, a := range s.Args {
		text = replaceValue(text, a, red[i])
	}
	text = replaceValue(text, s.Command, redactArg(s.Command))
	for k, v := range s.Env {
		if secretName(k) {
			text = replaceValue(text, v, redacted)
		}
	}
	for k, v := range s.Headers {
		if secretName(k) {
			text = replaceValue(text, v, redacted)
			if _, rest, ok := strings.Cut(v, " "); ok {
				text = replaceValue(text, strings.TrimSpace(rest), redacted)
			}
		}
	}
	return redactPairs(text, true)
}
