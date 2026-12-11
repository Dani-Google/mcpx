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
	"apikey": true, "accesskey": true, "privatekey": true,
}

// notSecretLast are trailing words that say the name holds a location or a
// public identifier, not the credential itself (--key-file, AWS_ACCESS_KEY_ID).
var notSecretLast = map[string]bool{
	"file": true, "path": true, "dir": true, "id": true, "name": true, "url": true, "uri": true,
	"type": true, "mode": true, "format": true, "host": true, "port": true,
}

var (
	camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	nameSplit     = regexp.MustCompile(`[^A-Za-z0-9]+`)
	urlInText     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s'"]+`)
)

// secretName reports whether name looks like it holds a credential.
func secretName(name string) bool {
	words := nameSplit.Split(strings.ToLower(camelBoundary.ReplaceAllString(name, "$1 $2")), -1)
	// camelBoundary adds spaces, which nameSplit also splits on.
	var w []string
	for _, x := range words {
		if x != "" {
			w = append(w, x)
		}
	}
	if len(w) == 0 || w[0] == "no" || notSecretLast[w[len(w)-1]] {
		return false
	}
	for _, x := range w {
		if secretWords[x] {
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

func redactArg(a string) string {
	if urlInText.MatchString(a) {
		// Mask the URL parts only: a "?key=" inside a URL is not a pair.
		return urlInText.ReplaceAllStringFunc(a, redactURL)
	}
	return redactPair(a)
}

// redactPair handles NAME=VALUE, --flag=VALUE, --env=NAME=VALUE and
// "Header: value".
func redactPair(a string) string {
	if i := strings.IndexByte(a, '='); i > 0 {
		name, val := a[:i], a[i+1:]
		if secretName(strings.TrimLeft(name, "-")) {
			return name + "=" + redacted
		}
		if strings.HasPrefix(name, "-") && strings.Contains(val, "=") {
			return name + "=" + redactPair(val)
		}
	}
	// HTTP header written as one argument: "Authorization: Bearer x".
	if i := strings.IndexByte(a, ':'); i > 0 && !strings.HasPrefix(a[i:], "://") {
		name := strings.TrimLeft(a[:i], "-")
		if j := strings.IndexByte(name, '='); j >= 0 {
			name = name[j+1:]
		}
		if secretName(name) && strings.TrimSpace(a[i+1:]) != "" {
			rest := a[i+1:]
			return a[:i+1] + rest[:len(rest)-len(strings.TrimLeft(rest, " \t"))] + redacted
		}
	}
	return a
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
