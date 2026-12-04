package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestInternal(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		// Public.
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
		{"64:ff9b::808:808", false}, // NAT64 of 8.8.8.8
		{"2002:808:808::1", false},  // 6to4 of 8.8.8.8
		{"::ffff:8.8.8.8", false},   // IPv4-mapped public
		{"100.63.255.255", false},   // just below shared space
		{"100.128.0.0", false},      // just above shared space
		{"198.20.0.0", false},       // just above benchmarking
		{"172.32.0.1", false},       // just above 172.16/12
		{"64:ff9b:2::1", false},     // outside the local-use NAT64 /48
		{"2001:1::1", false},        // outside Teredo 2001::/32
		{"223.255.255.255", false},  // just below 224/4
		// Internal IPv4.
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"127.0.0.1", true},
		{"127.255.255.254", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.169.254", true},
		{"100.64.0.1", true},
		{"100.100.100.200", true},
		{"192.0.0.1", true},
		{"198.18.0.1", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		// Internal IPv6.
		{"::", true},
		{"::1", true},
		{"fe80::1", true},
		{"fec0::1", true},
		{"fc00::1", true},
		{"fd00:ec2::254", true},
		{"ff02::1", true},
		{"100::1", true},
		{"2001::1", true},
		{"64:ff9b:1::1", true},
		// IPv4 hidden inside IPv6.
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"::ffff:10.0.0.1", true},
		{"::127.0.0.1", true},        // IPv4-compatible (deprecated)
		{"::a9fe:a9fe", true},        // IPv4-compatible 169.254.169.254
		{"64:ff9b::7f00:1", true},    // NAT64 of 127.0.0.1
		{"64:ff9b::a9fe:a9fe", true}, // NAT64 of 169.254.169.254
		{"64:ff9b::a00:1", true},     // NAT64 of 10.0.0.1
		{"2002:7f00:1::", true},      // 6to4 of 127.0.0.1
		{"2002:a9fe:a9fe::1", true},  // 6to4 of 169.254.169.254
		{"2002:c0a8:101:5::1", true}, // 6to4 of 192.168.1.1
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		if got := Internal(a); got != c.want {
			t.Errorf("Internal(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	if !Internal(netip.Addr{}) {
		t.Error("Internal(zero Addr) = false, want true (fail closed)")
	}
	if !Internal(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("Internal(fe80::1 with zone eth0) = false")
	}
}

// fakeResolver answers from a fixed table.
func fakeResolver(table map[string][]string) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(_ context.Context, _, host string) ([]netip.Addr, error) {
		ips, ok := table[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, s := range ips {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

func TestCheckHost(t *testing.T) {
	g := &Guard{LookupNetIP: fakeResolver(map[string][]string{
		"public.example":   {"93.184.215.14"},
		"internal.example": {"10.1.2.3"},
		"mixed.example":    {"93.184.215.14", "127.0.0.1"},
		"metadata.example": {"::ffff:169.254.169.254"},
	})}
	g.Trust("trusted.example")
	ctx := context.Background()
	for host, wantErr := range map[string]bool{
		"public.example":   false,
		"93.184.215.14":    false,
		"trusted.example":  false, // never resolved: trusted
		"TRUSTED.example":  false,
		"internal.example": true,
		"mixed.example":    true, // any internal answer refuses the host
		"metadata.example": true,
		"127.0.0.1":        true,
		"[::1]":            true,
		"::ffff:7f00:1":    true,
		"localhost":        true, // not in the fake table: refused without DNS
		"LOCALHOST.":       true,
		"api.localhost":    true,
		"missing.example":  true, // lookup error
	} {
		_, err := g.CheckHost(ctx, host)
		if (err != nil) != wantErr {
			t.Errorf("CheckHost(%q) err = %v, want error %v", host, err, wantErr)
		}
		if err != nil && !strings.Contains(host, "missing") && !errors.Is(err, ErrInternal) {
			t.Errorf("CheckHost(%q) err = %v, want ErrInternal", host, err)
		}
	}
}

func TestDialContextRefusesInternalAndDialsCheckedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	_, port, _ := net.SplitHostPort(u.Host)

	var resolved int
	g := &Guard{LookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		resolved++
		return fakeResolver(map[string][]string{"rebind.example": {"127.0.0.1"}})(ctx, network, host)
	}}
	if _, err := g.DialContext(context.Background(), "tcp", net.JoinHostPort("rebind.example", port)); !errors.Is(err, ErrInternal) {
		t.Fatalf("dial to a name resolving to loopback: err = %v, want ErrInternal", err)
	}
	if _, err := g.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port)); !errors.Is(err, ErrInternal) {
		t.Fatalf("dial to loopback literal: err = %v, want ErrInternal", err)
	}
	if resolved != 1 {
		t.Errorf("resolver called %d times, want 1 (IP literals are not resolved)", resolved)
	}

	// A trusted host is dialed as given.
	g.Trust("127.0.0.1")
	c, err := g.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("dial to trusted host: %v", err)
	}
	_ = c.Close()
}

func TestDialContextUsesResolvedAddress(t *testing.T) {
	// The guard must connect to the address it checked, not resolve the
	// name again (DNS rebinding). Make the check see a public address and
	// observe which address the dialer is asked for.
	var dialed string
	g := &Guard{
		LookupNetIP: fakeResolver(map[string][]string{"api.example": {"93.184.215.14"}}),
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("stop")
		},
	}
	_, _ = g.DialContext(context.Background(), "tcp", "api.example:443")
	if dialed != "93.184.215.14:443" {
		t.Errorf("dialed %q, want the checked address 93.184.215.14:443", dialed)
	}
}

func TestDialContextBadAddress(t *testing.T) {
	g := &Guard{}
	if _, err := g.DialContext(context.Background(), "tcp", "no-port"); err == nil {
		t.Error("dial without a port succeeded")
	}
}
