package clientip

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func req(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("POST", "/mcp/x", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestNoProxyStripsPort(t *testing.T) {
	tests := []struct{ remote, want string }{
		{"203.0.113.7:51244", "203.0.113.7"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"[fe80::1%eth0]:443", "fe80::1"},
		{"[::ffff:192.0.2.1]:80", "192.0.2.1"},
		{"203.0.113.7", "203.0.113.7"},   // no port
		{"[2001:db8::1]", "2001:db8::1"}, // brackets, no port
		{"2001:db8::1", "2001:db8::1"},   // bare v6
		{"@", "@"},                       // unix socket peer: raw value
		{"", ""},
		{"not-an-ip:99", "not-an-ip"},
	}
	var nilRes *Resolver
	empty, _ := New(nil)
	for _, tc := range tests {
		for name, res := range map[string]*Resolver{"nil": nilRes, "empty": empty} {
			if got := res.IP(req(tc.remote)); got != tc.want {
				t.Errorf("%s resolver, remote %q: got %q, want %q", name, tc.remote, got, tc.want)
			}
		}
	}
}

func TestHeadersIgnoredWithoutTrustedProxies(t *testing.T) {
	r := req("203.0.113.7:1", "198.51.100.9")
	r.Header.Set("Forwarded", "for=198.51.100.9")
	empty, _ := New(nil)
	for _, res := range []*Resolver{nil, empty} {
		if got := res.IP(r); got != "203.0.113.7" {
			t.Errorf("got %q, want the peer", got)
		}
	}
}

func TestTrustedProxy(t *testing.T) {
	res, err := New([]string{"10.0.0.0/8", "192.0.2.1", "2001:db8:ffff::/48", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		remote string
		xff    []string
		want   string
	}{
		{"single hop", "10.0.0.5:4000", []string{"198.51.100.9"}, "198.51.100.9"},
		{"multi hop chain", "10.0.0.5:4000", []string{"198.51.100.9, 10.1.1.1, 10.2.2.2"}, "198.51.100.9"},
		{"client forged left entry", "10.0.0.5:4000", []string{"1.2.3.4, 198.51.100.9, 10.1.1.1"}, "198.51.100.9"},
		{"spread over two header lines", "10.0.0.5:4000", []string{"1.2.3.4, 198.51.100.9", "10.1.1.1"}, "198.51.100.9"},
		{"untrusted peer forged header", "203.0.113.7:1", []string{"198.51.100.9"}, "203.0.113.7"},
		{"untrusted peer claiming trusted", "203.0.113.7:1", []string{"10.0.0.1"}, "203.0.113.7"},
		{"trusted peer, no header", "10.0.0.5:4000", nil, "10.0.0.5"},
		{"trusted peer, empty header", "10.0.0.5:4000", []string{""}, "10.0.0.5"},
		{"all trusted falls back to left-most", "10.0.0.5:4000", []string{"10.9.9.9, 10.1.1.1"}, "10.9.9.9"},
		{"single IP entry", "192.0.2.1:9", []string{"198.51.100.9"}, "198.51.100.9"},
		{"neighbour of single IP not trusted", "192.0.2.2:9", []string{"198.51.100.9"}, "192.0.2.2"},
		{"malformed right-most entry uses peer", "10.0.0.5:4000", []string{"198.51.100.9, garbage"}, "10.0.0.5"},
		{"empty entry in chain uses peer", "10.0.0.5:4000", []string{"198.51.100.9,, 10.1.1.1"}, "10.0.0.5"},
		{"malformed left of the client is never reached", "10.0.0.5:4000", []string{"garbage, 198.51.100.9"}, "198.51.100.9"},
		{"all trusted but left-most malformed uses peer", "10.0.0.5:4000", []string{"garbage, 10.1.1.1"}, "10.0.0.5"},
		{"entry with port", "10.0.0.5:4000", []string{"198.51.100.9:5555"}, "198.51.100.9"},
		{"bracketed v6 entry with port", "10.0.0.5:4000", []string{"[2001:db8::7]:5555"}, "2001:db8::7"},
		{"bracketed v6 entry", "10.0.0.5:4000", []string{"[2001:db8::7]"}, "2001:db8::7"},
		{"zone dropped", "10.0.0.5:4000", []string{"fe80::7%eth0"}, "fe80::7"},
		{"v4-mapped entry", "10.0.0.5:4000", []string{"::ffff:198.51.100.9"}, "198.51.100.9"},
		{"IPv6 trusted peer, v6 client", "[2001:db8:ffff::1]:443", []string{"2001:db8:1::5"}, "2001:db8:1::5"},
		{"IPv6 trusted peer, v4 client", "[::1]:443", []string{"198.51.100.9"}, "198.51.100.9"},
		{"IPv6 untrusted peer", "[2001:db8:1::1]:443", []string{"198.51.100.9"}, "2001:db8:1::1"},
		{"v4-mapped trusted peer", "[::ffff:10.0.0.5]:443", []string{"198.51.100.9"}, "198.51.100.9"},
		{"mixed v6 chain", "10.0.0.5:4000", []string{"2001:db8::9, 2001:db8:ffff::2"}, "2001:db8::9"},
		{"spaces and tabs", "10.0.0.5:4000", []string{" 198.51.100.9 \t,  10.1.1.1 "}, "198.51.100.9"},
	}
	for _, tc := range tests {
		if got := res.IP(req(tc.remote, tc.xff...)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestForwardedHeaderIgnored(t *testing.T) {
	res, _ := New([]string{"10.0.0.0/8"})
	r := req("10.0.0.5:4000")
	r.Header.Set("Forwarded", "for=198.51.100.9")
	if got := res.IP(r); got != "10.0.0.5" {
		t.Errorf("got %q: Forwarded must not be read", got)
	}
}

func TestHeaderNameCase(t *testing.T) {
	res, _ := New([]string{"10.0.0.0/8"})
	r := req("10.0.0.5:4000")
	r.Header.Set("x-FORWARDED-for", "198.51.100.9") // Set canonicalises the key
	if got := res.IP(r); got != "198.51.100.9" {
		t.Errorf("got %q", got)
	}
}

func TestMappedPrefix(t *testing.T) {
	res, err := New([]string{"::ffff:10.0.0.0/104"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.IP(req("10.0.0.5:1", "198.51.100.9")); got != "198.51.100.9" {
		t.Errorf("got %q", got)
	}
	if _, err := New([]string{"::ffff:0:0/80"}); err == nil {
		t.Error("expected error for a mapped prefix shorter than /96")
	}
}

func TestNewValidation(t *testing.T) {
	good := [][]string{{"10.0.0.0/8"}, {"192.0.2.1"}, {"2001:db8::/32"}, {"::1"}, {" 10.0.0.0/8 "}, {"0.0.0.0/0"}}
	for _, g := range good {
		if _, err := New(g); err != nil {
			t.Errorf("%v: unexpected error %v", g, err)
		}
	}
	bad := map[string]string{
		"":                    "empty",
		"10.0.0.0/33":         "10.0.0.0/33",
		"10.0.0.0/":           "10.0.0.0/",
		"nonsense":            "nonsense",
		"example.com":         "example.com",
		"10.0.0.0/8/9":        "10.0.0.0/8/9",
		"fe80::1%eth0":        "fe80::1%eth0",
		"10.0.0.0/-1":         "10.0.0.0/-1",
		"10.0.0.0/8, 1.1.1.1": "10.0.0.0/8, 1.1.1.1",
	}
	for in, want := range bad {
		_, err := New([]string{"10.0.0.0/8", in})
		if err == nil {
			t.Errorf("%q: expected an error", in)
			continue
		}
		if !strings.Contains(err.Error(), "trusted_proxies[1]") || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %q should name the entry and its index", in, err)
		}
	}
}
