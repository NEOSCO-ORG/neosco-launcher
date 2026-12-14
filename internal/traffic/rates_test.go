package traffic

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestRouteLimitSelection(t *testing.T) {
	for _, bad := range [][]string{{"0 /login"}, {"1 relative"}, {"1 /login/"}, {"1 /a/../b"}, {"2 /login", "3 /login"}, {"1 /test?q=1"}, {"1 //path"}, {"1000001 /"}} {
		s := defaults()
		s.PathLimits = bad
		if _, err := compile(s); err != ErrPolicy {
			t.Fatal("accepted", bad)
		}
	}
	p, _ := resolve(map[string]string{"*": `{"perMinute":50,"pathLimits":["1 /login","2 /login/reset"]}`, "lab": `{"perMinute":4}`}, "lab", "one")
	if p.Invalid || p.rateScope != "lab" || p.PerMinute != 4 {
		t.Fatal("scope")
	}
	var l limiter
	ip := netip.MustParseAddr("192.0.2.5")
	now := time.Unix(182, 0)
	test := func(app, path string, ok bool, limit string) {
		t.Helper()
		w := httptest.NewRecorder()
		if (l.charge(w, p, ip, now, "lab/"+app, path) == "") != ok || w.Header().Get("RateLimit-Limit") != limit || !ok && w.Header().Get("Retry-After") != "58" {
			t.Fatal(app, path, w.Header())
		}
	}
	test("one", "/login", true, "1")
	test("one", "/login/check", false, "1")
	test("one", "//login/check", false, "1")
	test("one", "/login/reset/email", true, "2")
	test("one", "/login2", true, "4")
	test("two", "/login", true, "4")
	test("two", "/other", false, "4")
	now = now.Add(time.Minute)
	test("one", "/login/check", true, "1")
	p, _ = resolve(map[string]string{"*": `{"pathLimits":["2 /login"]}`, "lab/one": `{"pathLimits":[]}`}, "lab", "one")
	if p.matchLimit("/login").limit != 0 {
		t.Fatal("explicit override lost")
	}
}

func TestRouteLimitAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{cache: map[string]*policy{}, layers: map[string]string{"*": `{"pathLimits":["1 /login"]}`}}
		for _, tc := range []struct {
			app, path string
			status    int
		}{{"one", "login", 200}, {"one", "login/check", 429}, {"one", "signin", 200}, {"two", "login", 200}} {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/"+tc.path, nil)
			allowedRequest(e, w, r, "lab", tc.app, tc.path)
			if w.Code != tc.status {
				t.Fatal(tc, w.Code)
			}
		}
	})
}
