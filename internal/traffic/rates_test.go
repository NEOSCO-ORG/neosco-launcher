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
	test := func(app, path string, ok bool, limit, retry string) {
		t.Helper()
		w := httptest.NewRecorder()
		if (l.charge(w, p, ip, now, "lab/"+app, path) == "") != ok || w.Header().Get("RateLimit-Limit") != limit || !ok && w.Header().Get("Retry-After") != retry {
			t.Fatal(app, path, w.Header())
		}
	}
	test("one", "/login", true, "1", "")
	test("one", "/login/check", false, "1", "60")
	test("one", "//login/check", false, "1", "60")
	test("one", "/login/reset/email", true, "2", "")
	test("one", "/login2", true, "4", "")
	test("two", "/login", true, "4", "")
	test("two", "/other", false, "4", "15")
	now = now.Add(time.Minute)
	test("one", "/login/check", true, "1", "")
	p, _ = resolve(map[string]string{"*": `{"pathLimits":["2 /login"]}`, "lab/one": `{"pathLimits":[]}`}, "lab", "one")
	if p.matchLimit("/login").limit != 0 {
		t.Fatal("explicit override lost")
	}
}

func TestTokenBucketBurstAndNoMinuteBoundarySpike(t *testing.T) {
	p, v := resolve(map[string]string{
		"*": `{"rateRules":[{"id":"api","pathPrefix":"/api","rate":6,"burst":3,"windowSeconds":60,"keyBy":"ip","action":"block"}]}`,
	}, "lab", "one")
	if v.Invalid {
		t.Fatal("unexpected invalid policy")
	}
	var l limiter
	ip := netip.MustParseAddr("192.0.2.10")
	// 1 second before a minute boundary (t = 59s).
	now := time.Unix(59, 0)
	check := func(at time.Time) (string, string, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/items", nil)
		out := l.evaluateRate(w, r, p, ip, "GET", at, "lab/one", "/api/items", false)
		return out.action, w.Header().Get("RateLimit-Remaining"), w.Header().Get("Retry-After")
	}
	// Burst of 3 succeeds immediately.
	for wantRem := 2; wantRem >= 0; wantRem-- {
		act, rem, _ := check(now)
		if act != "" || rem != string(rune('0'+wantRem)) {
			t.Fatalf("burst request failed: act=%q rem=%q wantRem=%d", act, rem, wantRem)
		}
	}
	// 4th request at same instant is rejected.
	if act, _, retry := check(now); act != "block" || retry != "10" {
		t.Fatalf("expected block with 10s retry, got act=%q retry=%q", act, retry)
	}
	// 2 seconds later (t = 61s, across minute boundary!): only 0.2 tokens refilled -> MUST still block (no 2x boundary spike).
	if act, _, _ := check(now.Add(2 * time.Second)); act != "block" {
		t.Fatalf("minute-boundary spike allowed: act=%q", act)
	}
	// 10 seconds after burst (t = 69s): 1 full token refilled -> allowed, then next immediately blocked.
	if act, _, _ := check(now.Add(10 * time.Second)); act != "" {
		t.Fatalf("expected steady refill allow at +10s, got %q", act)
	}
	if act, _, _ := check(now.Add(10 * time.Second)); act != "block" {
		t.Fatalf("expected block after consuming refilled token, got %q", act)
	}
}

func TestCountMinSketchOverflowAndSiblingIsolation(t *testing.T) {
	p, v := resolve(map[string]string{
		"*": `{"rateRules":[{"id":"pub","pathPrefix":"/","rate":4,"burst":4,"windowSeconds":60,"keyBy":"ip","action":"block"}]}`,
	}, "lab", "one")
	if v.Invalid {
		t.Fatal("unexpected invalid policy")
	}
	l := limiter{exactCap: 64}
	now := time.Unix(1000, 0)

	// Fill app "lab/one" exact table and overflow into CMS with 500 unique spoofed IPs.
	for i := 0; i < 500; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, byte(i / 256), byte(i % 256)})
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		out := l.evaluateRate(w, r, p, ip, "GET", now, "lab/one", "/", false)
		if out.action != "" {
			t.Fatalf("spurious rejection for single-hit IP %s during flood: %+v", ip, out)
		}
	}

	// Verify CMS was lazily initialized for lab/one and exact table did not exceed cap.
	tblOne := l.tableFor("lab/one:rule:pub")
	tblOne.mu.Lock()
	exactLen := len(tblOne.exact)
	hasCMS := tblOne.cms != nil
	tblOne.mu.Unlock()
	if exactLen > 64 || !hasCMS {
		t.Fatalf("expected exact<=64 and active CMS, got exact=%d cms=%v", exactLen, hasCMS)
	}

	// Heavy hitter arriving AFTER exact table filled is still throttled via CMS.
	heavyIP := netip.MustParseAddr("203.0.113.99")
	blockedCount := 0
	for range 10 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		out := l.evaluateRate(w, r, p, heavyIP, "GET", now, "lab/one", "/", false)
		if out.action == "block" {
			blockedCount++
		}
	}
	if blockedCount == 0 {
		t.Fatal("heavy hitter in CMS overflow was not throttled")
	}

	// Time-based counter halving lets the heavy hitter recover after decay intervals.
	afterDecay := now.Add(90 * time.Second)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	if out := l.evaluateRate(w, r, p, heavyIP, "GET", afterDecay, "lab/one", "/", false); out.action != "" {
		t.Fatalf("expected CMS counter decay to allow request, got %+v", out)
	}

	// Sibling application "lab/two" experiences zero spurious 429s and has no CMS overflow.
	for i := 0; i < 30; i++ {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		if out := l.evaluateRate(w, r, p, ip, "GET", now, "lab/two", "/", false); out.action != "" {
			t.Fatalf("sibling app experienced spurious rejection: %+v", out)
		}
	}
	tblTwo := l.tableFor("lab/two:rule:pub")
	tblTwo.mu.Lock()
	twoCMS := tblTwo.cms != nil
	tblTwo.mu.Unlock()
	if twoCMS {
		t.Fatal("sibling app should not have overflowed into CMS")
	}
}

func TestRateRulesValidationKeyByAndDetectMode(t *testing.T) {
	// Invalid rateRules must be rejected by compile.
	badRules := []RateRule{
		{Rate: 0},
		{Rate: 1000001},
		{Rate: 5, Burst: -1},
		{Rate: 5, WindowSeconds: 90000},
		{Rate: 5, PathPrefix: "relative"},
		{Rate: 5, Methods: []string{"bad"}},
		{Rate: 5, KeyBy: "unknown"},
		{Rate: 5, KeyBy: "header:"},
		{Rate: 5, KeyBy: "cookie:bad name"},
		{Rate: 5, Action: "tar-pit"},
		{ID: "Bad_ID", Rate: 5},
	}
	for _, br := range badRules {
		s := defaults()
		s.RateRules = []RateRule{br}
		if _, err := compile(s); err != ErrPolicy {
			t.Fatalf("expected ErrPolicy for %+v, got %v", br, err)
		}
	}
	// Duplicate IDs rejected.
	s := defaults()
	s.RateRules = []RateRule{{ID: "dup", Rate: 5}, {ID: "dup", Rate: 10}}
	if _, err := compile(s); err != ErrPolicy {
		t.Fatalf("expected ErrPolicy for duplicate IDs, got %v", err)
	}

	// KeyBy header:<name> hashes secret key and isolates distinct tokens.
	e := &Engine{cache: map[string]*policy{}, layers: map[string]string{
		"*": `{"rateRules":[
			{"id":"hdr","pathPrefix":"/api","methods":["POST"],"rate":1,"burst":1,"windowSeconds":60,"keyBy":"header:X-Api-Key","action":"block"},
			{"id":"ck","pathPrefix":"/sess","rate":1,"burst":1,"windowSeconds":60,"keyBy":"cookie:sid","action":"block"},
			{"id":"det","pathPrefix":"/probe","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip+method","action":"detect"}
		]}`,
	}}
	secretA := "super-secret-api-key-alpha"
	secretB := "super-secret-api-key-beta"
	doReq := func(method, target, hdr, ck string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = "192.0.2.50:1234"
		if hdr != "" {
			r.Header.Set("X-Api-Key", hdr)
		}
		if ck != "" {
			r.Header.Set("Cookie", "sid="+ck)
		}
		allowedRequest(e, w, r, "lab", "one", target[1:])
		return w.Code
	}
	if code := doReq("POST", "/api", secretA, ""); code != 200 {
		t.Fatalf("first secretA POST got %d", code)
	}
	if code := doReq("POST", "/api", secretA, ""); code != 429 {
		t.Fatalf("second secretA POST should be 429, got %d", code)
	}
	// Different API key from same IP is allowed.
	if code := doReq("POST", "/api", secretB, ""); code != 200 {
		t.Fatalf("secretB POST should be allowed, got %d", code)
	}
	// GET does not match methods:["POST"].
	if code := doReq("GET", "/api", secretA, ""); code != 200 {
		t.Fatalf("GET /api should bypass POST-only rule, got %d", code)
	}
	// Cookie keyBy isolates sessions.
	if code := doReq("GET", "/sess", "", "cookie-secret-1"); code != 200 {
		t.Fatalf("first cookie-1 got %d", code)
	}
	if code := doReq("GET", "/sess", "", "cookie-secret-1"); code != 429 {
		t.Fatalf("second cookie-1 should be 429, got %d", code)
	}
	if code := doReq("GET", "/sess", "", "cookie-secret-2"); code != 200 {
		t.Fatalf("cookie-2 should be allowed, got %d", code)
	}
	// Verify raw header/cookie secrets are never stored in bucket keys.
	for _, scopeName := range []string{"lab/one:rule:hdr", "lab/one:rule:ck"} {
		tbl := e.rates.tableFor(scopeName)
		tbl.mu.Lock()
		for k := range tbl.exact {
			if k == secretA || k == secretB || k == "cookie-secret-1" || k == "cookie-secret-2" {
				t.Fatalf("raw secret stored in bucket key: %q", k)
			}
		}
		tbl.mu.Unlock()
	}

	// Detect mode never blocks (no 429) and records detected events.
	if code := doReq("GET", "/probe", "", ""); code != 200 {
		t.Fatalf("first detect GET got %d", code)
	}
	if code := doReq("GET", "/probe", "", ""); code != 200 {
		t.Fatalf("second detect GET must not block, got %d", code)
	}
	// POST has a separate ip+method bucket.
	if code := doReq("POST", "/probe", "", ""); code != 200 {
		t.Fatalf("first detect POST got %d", code)
	}
	if code := doReq("POST", "/probe", "", ""); code != 200 {
		t.Fatalf("second detect POST must not block, got %d", code)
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
