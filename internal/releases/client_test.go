package releases

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPlatformAndPin(t *testing.T) {
	a := Artifact{Component: "service", Version: "1.0.0", OS: "linux", Arch: "amd64", SHA: "a"}
	b := a
	b.Version = "2.0.0"
	b.Arch = "*"
	c := a
	c.Version = "3.0.0-beta.1"
	items := []Artifact{a, b, c}
	for _, tc := range []struct {
		pin     string
		preview bool
		want    string
	}{{"", false, a.Version}, {b.Version, false, b.Version}, {"", true, c.Version}} {
		got, err := Select(items, "service", "", "linux", "amd64", tc.pin, tc.preview)
		if err != nil || got.Version != tc.want {
			t.Fatal("selection failed", err)
		}
	}
	for _, base := range []string{"http://example.invalid", "https://test@example.invalid", "https://example.invalid?x=y"} {
		if _, err := New(base, "", nil); err != ErrURL {
			t.Error("accepted invalid base")
		}
	}
}

func TestConflictsOnlyAtWinningRank(t *testing.T) {
	a := Artifact{Component: "site", Version: "1.0.0", OS: "*", Arch: "*", SHA: "a"}
	b, newer := a, a
	b.Compatibility.API = "v2"
	if _, err := Select([]Artifact{a, b}, "site", "", "linux", "amd64", "", false); err != ErrConflict {
		t.Fatal("conflicting compatibility for identical bytes", err)
	}
	b = a
	b.SHA = "b"
	newer.Version = "2.0.0"
	for _, items := range [][]Artifact{{a, b, newer}, {newer, b, a}, {a, newer, b}} {
		if item, err := Select(items, "site", "", "linux", "amd64", "", false); err != nil || item.Version != newer.Version {
			t.Fatal(item, err)
		}
		if _, err := Select(items, "site", "", "linux", "amd64", a.Version, false); err != ErrConflict {
			t.Fatal(err)
		}
	}
}

func TestRestrictedDestinationsRejectedByDefault(t *testing.T) {
	restricted := []string{
		"https://127.0.0.1",
		"https://127.0.0.2:8443",
		"https://[::1]:8443",
		"https://[::ffff:127.0.0.1]:8443",
		"https://169.254.169.254",
		"https://[fe80::1]",
		"https://[::ffff:169.254.169.254]",
		"https://10.0.0.1",
		"https://172.16.0.1",
		"https://192.168.1.1",
		"https://[fc00::1]",
		"https://[fd12:3456::1]",
		"https://[::ffff:10.0.0.1]",
		"https://0.0.0.0",
		"https://0.0.0.1",
		"https://[::]",
		"https://224.0.0.1",
		"https://[ff02::1]",
		"https://100.64.0.1",
	}
	for _, base := range restricted {
		if _, err := New(base, "token", nil); !errors.Is(err, ErrBlockedHost) {
			t.Errorf("New(%q, nil) = %v, want ErrBlockedHost", base, err)
		}
	}
	for _, base := range []string{"https://93.184.216.34", "https://[2606:2800:220:1:248:1893:25c8:1946]"} {
		if _, err := New(base, "token", nil); err != nil {
			t.Errorf("New(%q, nil) rejected public IP: %v", base, err)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	if _, err := New(srv.URL, "token", srv.Client().Transport); err != nil {
		t.Fatalf("custom transport should remain allowed: %v", err)
	}
}

func TestDefaultTransportRefusesLoopbackBeforeDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultSafeTransport().DialContext(t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("DialContext loopback literal = %v, want ErrBlockedHost", err)
	}
	client, err := New("https://localhost:"+port, "token", nil)
	if err != nil {
		t.Fatalf("New(localhost) unexpected error: %v", err)
	}
	if _, err := client.Discover(t.Context()); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("Discover(localhost) = %v, want ErrBlockedHost", err)
	}
	if _, err := client.Login(t.Context(), "user", "pass"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("Login(localhost) = %v, want ErrBlockedHost", err)
	}
	artifact := Artifact{Path: "objects/site.zip", Size: 10, SHA: strings.Repeat("a", 64)}
	if _, err := client.Stage(t.Context(), t.TempDir(), "repo", artifact, DefaultLimits); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("Stage(localhost) = %v, want ErrBlockedHost", err)
	}
	if got := accepted.Load(); got != 0 {
		t.Fatalf("loopback listener accepted %d connections, want 0", got)
	}
}

type stubResolver struct {
	addrs []netip.Addr
	err   error
}

func (s stubResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s.addrs, s.err
}

func TestSafeDialContextPostDNSValidationAndPinning(t *testing.T) {
	cases := []struct {
		name  string
		addrs []netip.Addr
	}{
		{"loopback", []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		{"mapped-loopback", []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}},
		{"link-local", []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		{"rfc1918", []netip.Addr{netip.MustParseAddr("10.1.2.3")}},
		{"ula", []netip.Addr{netip.MustParseAddr("fd00::1")}},
		{"mixed-public-and-private", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.168.1.10")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dialed := false
			dial := safeDialContext(stubResolver{addrs: tc.addrs}, func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("should not dial")
			})
			if _, err := dial(t.Context(), "tcp", "releases.example.test:443"); !errors.Is(err, ErrBlockedHost) {
				t.Fatalf("got %v, want ErrBlockedHost", err)
			}
			if dialed {
				t.Fatal("dialer was invoked for restricted resolved address")
			}
		})
	}

	var dialedAddr string
	sentinel := errors.New("dialed pinned ip")
	dial := safeDialContext(
		stubResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		func(_ context.Context, _, address string) (net.Conn, error) {
			dialedAddr = address
			return nil, sentinel
		},
	)
	if _, err := dial(t.Context(), "tcp", "releases.example.test:443"); !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want sentinel", err)
	}
	if dialedAddr != "93.184.216.34:443" {
		t.Fatalf("dialed %q, want pinned IP %q", dialedAddr, "93.184.216.34:443")
	}
}

func TestAllowedReleaseHostsEnvOverride(t *testing.T) {
	t.Setenv("NEOSCO_RELEASE_ALLOWED_HOSTS", "127.0.0.1, 10.20.0.0/16, invalid-entry")
	if _, err := New("https://127.0.0.1:8443", "token", nil); err != nil {
		t.Fatalf("New(127.0.0.1) with allowlist failed: %v", err)
	}
	if _, err := New("https://10.20.1.5:8443", "token", nil); err != nil {
		t.Fatalf("New(10.20.1.5) with CIDR allowlist failed: %v", err)
	}
	for _, blocked := range []string{
		"https://169.254.169.254",
		"https://10.21.0.1",
		"https://[::1]",
		"https://192.168.1.1",
	} {
		if _, err := New(blocked, "token", nil); !errors.Is(err, ErrBlockedHost) {
			t.Fatalf("New(%q) = %v, want ErrBlockedHost", blocked, err)
		}
	}
}
