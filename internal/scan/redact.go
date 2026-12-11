package scan

import (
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
	return strings.HasSuffix(x, "pwd")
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
func redactArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	maskNext := false
	for i, a := range args {
		if maskNext {
			maskNext = false
			if !strings.HasPrefix(a, "-") {
				out[i] = redacted
				continue
			}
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
	return redactPairs(a)
}

// valueEnd returns the end of the value that starts at i: it stops at a
// space, quote or separator, and takes "Bearer x" as one value.
func valueEnd(s string, i int) int {
	j := i
	for _, p := range []string{"Bearer ", "bearer ", "Basic ", "basic "} {
		if strings.HasPrefix(s[i:], p) {
			j = i + len(p)
			break
		}
	}
	for j < len(s) && !strings.ContainsRune(" \t\"&;,}]'", rune(s[j])) {
		j++
	}
	return j
}

// redactPairs masks the value of every secret-looking pair in s. A value
// that is not masked is scanned too, so --env=TOKEN=x is found.
func redactPairs(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		m := pairStart.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		name, sepEnd := s[pos+m[2]:pos+m[3]], pos+m[1]
		b.WriteString(s[pos:sepEnd])
		pos = sepEnd
		if secretName(name) && sepEnd < len(s) {
			if end := valueEnd(s, sepEnd); end > sepEnd {
				b.WriteString(redacted)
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

// redactError masks URLs and this server's args in an error message: net/http
// puts the whole URL in its errors, and a start error may echo the command.
func (s Server) redactError(text string) string {
	text = urlInText.ReplaceAllStringFunc(text, redactURL)
	if s.Transport != "stdio" {
		return text
	}
	red := redactArgs(s.Args)
	for i, a := range s.Args {
		if a != "" && a != red[i] {
			text = strings.ReplaceAll(text, a, red[i])
		}
	}
	if c := redactArg(s.Command); c != s.Command {
		text = strings.ReplaceAll(text, s.Command, c)
	}
	return text
}
