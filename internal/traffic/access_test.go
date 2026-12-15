package traffic

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMethodPaths(t *testing.T) {
	s := defaults()
	s.AllowedPaths = []string{"GET prefix:/reports/", "POST regex:^/submit$", "glob:/public/*"}
	s.Paths = []string{"GET glob:/reports/private*", "DELETE prefix:/public"}
	p, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		verb, path string
		want       bool
	}{
		{"GET", "/reports/view", true}, {"POST", "/reports/view", false}, {"GET", "/reports/private", false}, {"GET", "/reports//private", false}, {"POST", "/submit", true}, {"POST", "/submit/a", false}, {"DELETE", "/public/x", false}, {"GET", "/public/x", true},
	} {
		if (p.pathRestriction(tc.verb, tc.path) == "") != tc.want {
			t.Fatal(tc)
		}
	}
	for _, rule := range []string{"get prefix:/", "PATCH glob:[", "POST regex:[", "GET file:/read", "POST /test"} {
		s.AllowedPaths = []string{rule}
		if _, err = compile(s); err != ErrPolicy {
			t.Fatal(rule)
		}
	}
}

func TestCountryReloadAndIsolation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SavePolicy("owner", "*", `{"trusted":["127.0.0.1"],"deny":["192.0.2.1"],"allowCountries":["CA","DE"],"denyCountries":["DE"]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	test := func(ip string, allowed bool) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:9999"
		r.Header.Set("X-Forwarded-For", ip)
		if allowedRequest(e, w, r, "lab", "one", "") != allowed {
			t.Fatal(ip, allowed, w.Code)
		}
	}
	test("192.0.2.1", false)
	test("192.0.2.200", true)
	load := func(data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "geoip.csv"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := e.ReloadCountries("owner"); err != nil {
			t.Fatal(err)
		}
	}
	load("network,country\n192.0.2.0/24,CA\n192.0.2.128/25,DE\n2001:db8::/32,CA\n")
	if status := e.CountryStatus(); status.Networks != 3 || status.Failed {
		t.Fatal(status)
	}
	test("192.0.2.1", false)
	test("192.0.2.6", true)
	test("192.0.2.200", false)
	test("198.51.100.5", false)
	test("2001:db8::1", true)
	for _, bad := range []string{"", "192.0.2.1/24,CA", "192.0.2.0/24,ZZ", "192.0.2.0/24,CA\n192.0.2.0/24,DE", "broken"} {
		load(bad)
		status := e.CountryStatus()
		if !status.Failed || status.Networks != 3 {
			t.Fatal(bad, status)
		}
		test("192.0.2.200", false)
	}
	e, err = New(db)
	if err != nil || !e.CountryStatus().Failed {
		t.Fatal("corrupt data on startup", err)
	}
	test("192.0.2.200", true)
	test("192.0.2.1", false)
	load("192.0.2.0/24,DE")
	test("192.0.2.6", false)
}

func TestCountryOptions(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range countryOptions() {
		if !countryCode(code) || seen[code] {
			t.Fatalf("invalid or repeated country option %q", code)
		}
		seen[code] = true
	}
	if !seen["CA"] || !seen["KR"] || seen["ZZ"] {
		t.Error("unexpected country choices")
	}
}
