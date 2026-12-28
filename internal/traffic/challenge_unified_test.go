package traffic

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDefaultChallengeFallbackFailsClosed(t *testing.T) {
	if got := defaults().ChallengeFallback; got != "block" {
		t.Fatalf("defaults().ChallengeFallback = %q, want %q", got, "block")
	}

	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SavePolicy("owner", "*", `{"waf":"challenge"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Non-HTML and mutating requests are blocked by default.
	for _, tc := range []struct {
		method string
		accept string
	}{
		{"POST", "text/html"},
		{"PUT", "text/html"},
		{"DELETE", "text/html"},
		{"GET", "application/json"},
	} {
		r := httptest.NewRequest(tc.method, "/api/items?q=%3Cscript%3E", nil)
		r.RemoteAddr = "192.0.2.10:5000"
		r.Header.Set("Accept", tc.accept)
		w := httptest.NewRecorder()
		if allowedRequest(e, w, r, "lab", "api", "api/items") || w.Code != http.StatusForbidden {
			t.Fatalf("%s Accept:%s expected 403 block under default fallback, got code=%d", tc.method, tc.accept, w.Code)
		}
	}

	// Explicitly configured "detect" fallback preserves legacy allow-and-detect behavior.
	if err = db.SavePolicy("owner", "*", `{"waf":"challenge","challengeFallback":"detect"}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		accept string
	}{
		{"POST", "text/html"},
		{"GET", "application/json"},
	} {
		r := httptest.NewRequest(tc.method, "/api/items?q=%3Cscript%3E", nil)
		r.RemoteAddr = "192.0.2.10:5001"
		r.Header.Set("Accept", tc.accept)
		w := httptest.NewRecorder()
		if !allowedRequest(e, w, r, "lab", "api", "api/items") || w.Code != http.StatusOK {
			t.Fatalf("%s Accept:%s expected 200 under explicit detect fallback, got code=%d", tc.method, tc.accept, w.Code)
		}
	}
}

func TestPoWReplayRejectedAndBoundedReplayCache(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SavePolicy("owner", "*", `{"waf":"challenge","challengeDifficulty":6,"botMode":"challenge","botChallengeDifficulty":6,"rateRules":[{"id":"r","pathPrefix":"/app","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.challenge.difficulty = 6

	// 1. WAF PoW replay: first submission succeeds (303), second returns 403.
	req := httptest.NewRequest("GET", "/lab/site/search?q=%3Cscript%3E", nil)
	req.RemoteAddr = "192.0.2.20:1111"
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	allowedRequest(e, w, req, "lab", "site", "search")
	token := extractInputValue(t, w.Body.String(), "token")
	nonce := solveWAFPoWForTest(t, token)

	submitWAF := func() int {
		form := url.Values{"token": {token}, "nonce": {nonce}, "redirect": {"/lab/site/search"}}
		r := httptest.NewRequest("POST", "/lab/site/.well-known/neosco-challenge", strings.NewReader(form.Encode()))
		r.RemoteAddr = "192.0.2.20:1112"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		allowedRequest(e, rec, r, "lab", "site", ".well-known/neosco-challenge")
		return rec.Code
	}
	if code := submitWAF(); code != http.StatusSeeOther {
		t.Fatalf("first WAF PoW submission got %d, want 303", code)
	}
	if code := submitWAF(); code != http.StatusForbidden {
		t.Fatalf("replayed WAF PoW submission got %d, want 403", code)
	}

	// 2. Rate PoW replay: first succeeds (303), second returns 403.
	rateTok := e.challenge.issueToken(challengeKindRate, scope("lab", "site"), netip.MustParseAddr("192.0.2.21"), 6, challengeTokenTTL, time.Now())
	rateSol := solvePoWForTest(rateTok, 6)
	submitRate := func() int {
		form := url.Values{"token": {rateTok}, "solution": {rateSol}, "returnTo": {"/app"}}
		r := httptest.NewRequest("POST", "/app?__neosco_challenge=1", strings.NewReader(form.Encode()))
		r.RemoteAddr = "192.0.2.21:1113"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		allowedRequest(e, rec, r, "lab", "site", "app")
		return rec.Code
	}
	if code := submitRate(); code != http.StatusSeeOther {
		t.Fatalf("first rate PoW submission got %d, want 303", code)
	}
	if code := submitRate(); code != http.StatusForbidden {
		t.Fatalf("replayed rate PoW submission got %d, want 403", code)
	}

	// 3. Bot PoW replay: first succeeds (204), second returns 403.
	botTok := e.challenge.issueToken(challengeKindBot, scope("lab", "site"), netip.MustParseAddr("192.0.2.22"), 6, botChallengeTTL, time.Now())
	botSol := solvePoWForTest(botTok, 6)
	submitBot := func() int {
		r := scraperRequest("GET", "/docs", "192.0.2.22")
		r.Header.Set(botChallengeHeaderTok, botTok)
		r.Header.Set(botChallengeHeaderSol, botSol)
		rec := httptest.NewRecorder()
		allowedRequest(e, rec, r, "lab", "site", "docs")
		return rec.Code
	}
	if code := submitBot(); code != http.StatusNoContent {
		t.Fatalf("first bot PoW submission got %d, want 204", code)
	}
	if code := submitBot(); code != http.StatusForbidden {
		t.Fatalf("replayed bot PoW submission got %d, want 403", code)
	}

	// 4. Replay cache enforces strict memory cap and expires entries after TTL.
	cache := replayCache{maxSize: 3}
	base := time.Unix(1_700_000_000, 0)
	if !cache.consume("k1", base.Add(10*time.Second).Unix(), base) {
		t.Fatal("expected k1 to be accepted")
	}
	if cache.consume("k1", base.Add(10*time.Second).Unix(), base.Add(5*time.Second)) {
		t.Fatal("expected k1 replay within TTL to be rejected")
	}
	_ = cache.consume("k2", base.Add(20*time.Second).Unix(), base)
	_ = cache.consume("k3", base.Add(30*time.Second).Unix(), base)
	_ = cache.consume("k4", base.Add(40*time.Second).Unix(), base)
	if len(cache.entries) > 3 {
		t.Fatalf("replay cache exceeded maxSize=3: len=%d", len(cache.entries))
	}
	// After expiry window, old entries are swept and new entry succeeds.
	later := base.Add(2 * time.Minute)
	if !cache.consume("k5", later.Add(10*time.Second).Unix(), later) {
		t.Fatal("expected k5 after sweep to be accepted")
	}
	if len(cache.entries) != 1 {
		t.Fatalf("expected expired entries to be swept, got len=%d", len(cache.entries))
	}
}

func TestMultiAppCookieIsolationOnSameHost(t *testing.T) {
	e := &Engine{
		cache:     map[string]*policy{},
		challenge: challengeService{difficulty: 6},
		layers: map[string]string{
			"*": `{"waf":"challenge","challengeDifficulty":6,"botMode":"challenge","botChallengeDifficulty":6,"rateRules":[{"id":"r","pathPrefix":"/","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`,
		},
	}

	clientAddr := "192.0.2.30:4000"
	clientIP := netip.MustParseAddr("192.0.2.30")
	jar := map[string]*http.Cookie{}
	addJar := func(r *http.Request) {
		for _, c := range jar {
			r.AddCookie(c)
		}
	}
	saveCookies := func(rec *httptest.ResponseRecorder) *http.Cookie {
		cs := rec.Result().Cookies()
		if len(cs) != 1 {
			t.Fatalf("expected 1 cookie, got %+v", cs)
		}
		jar[cs[0].Name] = cs[0]
		return cs[0]
	}

	// Issue WAF, bot, and rate cookies for both app "alpha" and app "beta" on the same host.
	names := map[string]string{}
	for _, app := range []string{"alpha", "beta"} {
		// WAF
		wtok := e.issueChallengeToken("lab", app, clientIP, 6, time.Now())
		wnonce := solveWAFPoWForTest(t, wtok)
		wform := url.Values{"token": {wtok}, "nonce": {wnonce}, "redirect": {"/" + app + "/"}}
		wr := httptest.NewRequest("POST", "/"+app+"/.well-known/neosco-challenge", strings.NewReader(wform.Encode()))
		wr.RemoteAddr = clientAddr
		wr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ww := httptest.NewRecorder()
		allowedRequest(e, ww, wr, "lab", app, ".well-known/neosco-challenge")
		if ww.Code != http.StatusSeeOther {
			t.Fatalf("WAF verify %s failed: %d", app, ww.Code)
		}
		names["waf:"+app] = saveCookies(ww).Name

		// Bot
		btok := e.challenge.issueToken(challengeKindBot, scope("lab", app), clientIP, 6, botChallengeTTL, time.Now())
		bsol := solvePoWForTest(btok, 6)
		br := scraperRequest("GET", "/"+app+"/page", "192.0.2.30")
		br.Header.Set(botChallengeHeaderTok, btok)
		br.Header.Set(botChallengeHeaderSol, bsol)
		bw := httptest.NewRecorder()
		allowedRequest(e, bw, br, "lab", app, "page")
		if bw.Code != http.StatusNoContent {
			t.Fatalf("bot verify %s failed: %d", app, bw.Code)
		}
		names["bot:"+app] = saveCookies(bw).Name

		// Rate
		rtok := e.challenge.issueToken(challengeKindRate, scope("lab", app), clientIP, 6, challengeTokenTTL, time.Now())
		rsol := solvePoWForTest(rtok, 6)
		rform := url.Values{"token": {rtok}, "solution": {rsol}, "returnTo": {"/" + app + "/page"}}
		rr := httptest.NewRequest("POST", "/"+app+"/page?__neosco_challenge=1", strings.NewReader(rform.Encode()))
		rr.RemoteAddr = clientAddr
		rr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		allowedRequest(e, rw, rr, "lab", app, "page")
		if rw.Code != http.StatusSeeOther {
			t.Fatalf("rate verify %s failed: %d", app, rw.Code)
		}
		names["rate:"+app] = saveCookies(rw).Name
	}

	// All 6 cookie names must be distinct so neither app overwrites the other.
	if len(jar) != 6 {
		t.Fatalf("expected 6 distinct cookies in shared host jar, got %d: %v", len(jar), names)
	}

	// Both apps pass rate + bot + WAF simultaneously with the shared cookie jar.
	for _, app := range []string{"alpha", "beta"} {
		for range 3 {
			r := scraperRequest("GET", "/"+app+"/search?q=%3Cscript%3E", "192.0.2.30")
			addJar(r)
			w := httptest.NewRecorder()
			if !allowedRequest(e, w, r, "lab", app, "search") || w.Code != http.StatusOK {
				t.Fatalf("expected cleared request for %s to succeed, got %d", app, w.Code)
			}
		}
	}
}

func TestReverseProxyHTTPSCookieSecureAttribute(t *testing.T) {
	e := &Engine{
		cache:     map[string]*policy{},
		challenge: challengeService{difficulty: 6},
		layers: map[string]string{
			"*": `{"trusted":["10.0.0.1"],"waf":"challenge","challengeDifficulty":6,"botMode":"challenge","botChallengeDifficulty":6,"rateRules":[{"id":"r","pathPrefix":"/","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`,
		},
	}

	clientIP := netip.MustParseAddr("198.51.100.42")
	check := func(name, peer string, wantSecure bool) {
		t.Helper()
		// WAF
		wtok := e.issueChallengeToken("lab", "site", clientIP, 6, time.Now())
		wform := url.Values{"token": {wtok}, "nonce": {solveWAFPoWForTest(t, wtok)}, "redirect": {"/"}}
		wr := httptest.NewRequest("POST", "/.well-known/neosco-challenge", strings.NewReader(wform.Encode()))
		wr.RemoteAddr = peer + ":9000"
		wr.Header.Set("X-Forwarded-For", clientIP.String())
		wr.Header.Set("X-Forwarded-Proto", "https")
		wr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ww := httptest.NewRecorder()
		allowedRequest(e, ww, wr, "lab", "site", ".well-known/neosco-challenge")
		if ww.Code != http.StatusSeeOther {
			t.Fatalf("%s WAF verify failed: %d", name, ww.Code)
		}
		wc := ww.Result().Cookies()[0]
		if wc.Secure != wantSecure || strings.HasPrefix(wc.Name, "__Host-") != wantSecure {
			t.Fatalf("%s WAF cookie: secure=%v name=%q wantSecure=%v", name, wc.Secure, wc.Name, wantSecure)
		}

		// Bot
		btok := e.challenge.issueToken(challengeKindBot, scope("lab", "site"), clientIP, 6, botChallengeTTL, time.Now())
		br := scraperRequest("GET", "/docs", clientIP.String())
		br.RemoteAddr = peer + ":9001"
		br.Header.Set("X-Forwarded-For", clientIP.String())
		br.Header.Set("X-Forwarded-Proto", "https")
		br.Header.Set(botChallengeHeaderTok, btok)
		br.Header.Set(botChallengeHeaderSol, solvePoWForTest(btok, 6))
		bw := httptest.NewRecorder()
		allowedRequest(e, bw, br, "lab", "site", "docs")
		if bw.Code != http.StatusNoContent {
			t.Fatalf("%s bot verify failed: %d", name, bw.Code)
		}
		bc := bw.Result().Cookies()[0]
		if bc.Secure != wantSecure || strings.HasPrefix(bc.Name, "__Host-") != wantSecure {
			t.Fatalf("%s bot cookie: secure=%v name=%q wantSecure=%v", name, bc.Secure, bc.Name, wantSecure)
		}

		// Rate
		rtok := e.challenge.issueToken(challengeKindRate, scope("lab", "site"), clientIP, 6, challengeTokenTTL, time.Now())
		rform := url.Values{"token": {rtok}, "solution": {solvePoWForTest(rtok, 6)}, "returnTo": {"/"}}
		rr := httptest.NewRequest("POST", "/?__neosco_challenge=1", strings.NewReader(rform.Encode()))
		rr.RemoteAddr = peer + ":9002"
		rr.Header.Set("X-Forwarded-For", clientIP.String())
		rr.Header.Set("X-Forwarded-Proto", "https")
		rr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		allowedRequest(e, rw, rr, "lab", "site", "")
		if rw.Code != http.StatusSeeOther {
			t.Fatalf("%s rate verify failed: %d", name, rw.Code)
		}
		rc := rw.Result().Cookies()[0]
		if rc.Secure != wantSecure || strings.HasPrefix(rc.Name, "__Host-") != wantSecure {
			t.Fatalf("%s rate cookie: secure=%v name=%q wantSecure=%v", name, rc.Secure, rc.Name, wantSecure)
		}
	}

	check("trusted-proxy", "10.0.0.1", true)
	// Untrusted peer uses its own IP as clientIP; verify X-Forwarded-Proto is ignored.
	clientIP = netip.MustParseAddr("198.51.100.99")
	check("untrusted-peer", "198.51.100.99", false)
}

func TestSharedPreVerificationEnforcesBansACLsCountryAndRates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = os.WriteFile(filepath.Join(dir, "geoip.csv"), []byte("192.0.2.101/32,DE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "*", `{
		"alwaysAllow":["192.0.2.250"],
		"deny":["192.0.2.100"],
		"denyCountries":["DE"],
		"perMinute":1,
		"waf":"challenge",
		"challengeDifficulty":6,
		"botMode":"challenge",
		"botChallengeDifficulty":6,
		"rateRules":[{"id":"r","pathPrefix":"/","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]
	}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.challenge.difficulty = 6
	// Ban 192.0.2.102 on lab/site.
	if err = db.Ban(state.Ban{
		ID:          "ban-1",
		Environment: "lab",
		App:         "site",
		Address:     "192.0.2.102",
		Expires:     time.Now().Add(10 * time.Minute).Unix(),
		Level:       1,
		Source:      "manual",
	}); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}

	verifyAllEndpoints := func(ipStr string, wantCode int, label string) {
		t.Helper()
		ip := netip.MustParseAddr(ipStr)

		// WAF verify
		wtok := e.issueChallengeToken("lab", "site", ip, 6, time.Now())
		wform := url.Values{"token": {wtok}, "nonce": {solveWAFPoWForTest(t, wtok)}, "redirect": {"/"}}
		wr := httptest.NewRequest("POST", "/.well-known/neosco-challenge", strings.NewReader(wform.Encode()))
		wr.RemoteAddr = ipStr + ":5000"
		wr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ww := httptest.NewRecorder()
		allowedRequest(e, ww, wr, "lab", "site", ".well-known/neosco-challenge")
		if ww.Code != wantCode {
			t.Fatalf("%s WAF verify got %d, want %d", label, ww.Code, wantCode)
		}

		// Rate verify
		rtok := e.challenge.issueToken(challengeKindRate, scope("lab", "site"), ip, 6, challengeTokenTTL, time.Now())
		rform := url.Values{"token": {rtok}, "solution": {solvePoWForTest(rtok, 6)}, "returnTo": {"/"}}
		rr := httptest.NewRequest("POST", "/?__neosco_challenge=1", strings.NewReader(rform.Encode()))
		rr.RemoteAddr = ipStr + ":5001"
		rr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rw := httptest.NewRecorder()
		allowedRequest(e, rw, rr, "lab", "site", "")
		if rw.Code != wantCode {
			t.Fatalf("%s rate verify got %d, want %d", label, rw.Code, wantCode)
		}

		// Bot verify
		btok := e.challenge.issueToken(challengeKindBot, scope("lab", "site"), ip, 6, botChallengeTTL, time.Now())
		br := scraperRequest("GET", "/docs", ipStr)
		br.Header.Set(botChallengeHeaderTok, btok)
		br.Header.Set(botChallengeHeaderSol, solvePoWForTest(btok, 6))
		bw := httptest.NewRecorder()
		allowedRequest(e, bw, br, "lab", "site", "docs")
		if bw.Code != wantCode {
			t.Fatalf("%s bot verify got %d, want %d", label, bw.Code, wantCode)
		}
	}

	verifyAllEndpoints("192.0.2.100", http.StatusForbidden, "denied-ip")
	verifyAllEndpoints("192.0.2.101", http.StatusForbidden, "country-blocked")
	verifyAllEndpoints("192.0.2.102", http.StatusForbidden, "banned-ip")

	// Rate-limited IP: exhaust perMinute=2 on 192.0.2.103, then verify all 3 endpoints return 429.
	for range 2 {
		r := browserRequest("GET", "/ok")
		r.RemoteAddr = "192.0.2.103:5000"
		w := httptest.NewRecorder()
		allowedRequest(e, w, r, "lab", "site", "ok")
	}
	verifyAllEndpoints("192.0.2.103", http.StatusTooManyRequests, "rate-limited")

	// Exempt IP (alwaysAllow) passes verification on all 3 endpoints even if banned.
	if err = db.Ban(state.Ban{
		ID:          "ban-exempt",
		Environment: "lab",
		App:         "site",
		Address:     "192.0.2.250",
		Expires:     time.Now().Add(10 * time.Minute).Unix(),
		Level:       1,
		Source:      "manual",
	}); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	ipExempt := netip.MustParseAddr("192.0.2.250")
	wtok := e.issueChallengeToken("lab", "site", ipExempt, 6, time.Now())
	wform := url.Values{"token": {wtok}, "nonce": {solveWAFPoWForTest(t, wtok)}, "redirect": {"/"}}
	wr := httptest.NewRequest("POST", "/.well-known/neosco-challenge", strings.NewReader(wform.Encode()))
	wr.RemoteAddr = "192.0.2.250:5000"
	wr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ww := httptest.NewRecorder()
	allowedRequest(e, ww, wr, "lab", "site", ".well-known/neosco-challenge")
	if ww.Code != http.StatusSeeOther {
		t.Fatalf("exempt IP WAF verify got %d, want 303", ww.Code)
	}
}

func TestChallengeInterstitialSecurityHeadersAndBotDifficulty(t *testing.T) {
	// Validate configurable botChallengeDifficulty bounds and weaker() detection.
	for _, raw := range []string{`{"botChallengeDifficulty":0}`, `{"botChallengeDifficulty":25}`} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatalf("expected ErrPolicy for %s, got %v", raw, err)
		}
	}
	strong := defaults()
	strong.BotChallengeDifficulty = 16
	weak := strong
	weak.BotChallengeDifficulty = 10
	if !weaker(strong, weak) || weaker(weak, strong) {
		t.Fatal("weaker() failed for botChallengeDifficulty")
	}

	e := &Engine{
		cache:     map[string]*policy{},
		challenge: challengeService{difficulty: 6},
		layers: map[string]string{
			"*": `{"waf":"challenge","challengeDifficulty":6,"botMode":"challenge","botChallengeDifficulty":7,"rateRules":[{"id":"r","pathPrefix":"/app","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`,
		},
	}

	checkHeaders := func(label string, w *httptest.ResponseRecorder) {
		t.Helper()
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'nonce-") || !strings.Contains(csp, "style-src 'nonce-") {
			t.Fatalf("%s missing nonce-based CSP: %q", label, csp)
		}
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q, want nosniff", label, got)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s Cache-Control = %q, want no-store", label, got)
		}
		if !strings.Contains(strings.Join(w.Header().Values("Vary"), ","), "Accept") {
			t.Fatalf("%s missing Vary: Accept: %v", label, w.Header().Values("Vary"))
		}
		nonceRe := regexp.MustCompile(`script-src 'nonce-([0-9a-f]+)'`)
		m := nonceRe.FindStringSubmatch(csp)
		if len(m) != 2 {
			t.Fatalf("%s failed to parse CSP nonce: %q", label, csp)
		}
		body := w.Body.String()
		if !strings.Contains(body, `<script nonce="`+m[1]+`">`) || !strings.Contains(body, `<style nonce="`+m[1]+`">`) {
			t.Fatalf("%s body script/style nonce mismatch with CSP nonce %q", label, m[1])
		}
	}

	// Bot interstitial headers + configured difficulty (7).
	bw := httptest.NewRecorder()
	allowedRequest(e, bw, scraperRequest("GET", "/docs", "192.0.2.40"), "lab", "site", "docs")
	checkHeaders("bot", bw)
	tokRe := regexp.MustCompile(`var token = "([^"]+)"`)
	tm := tokRe.FindStringSubmatch(bw.Body.String())
	if len(tm) != 2 || strings.Split(tm[1], ".")[2] != "7" {
		t.Fatalf("expected bot token with difficulty 7, got %v", tm)
	}

	// WAF interstitial headers.
	ww := httptest.NewRecorder()
	wr := browserRequest("GET", "/search?q=%3Cscript%3E")
	allowedRequest(e, ww, wr, "lab", "site", "search")
	checkHeaders("waf", ww)

	// Rate interstitial headers.
	r1 := browserRequest("GET", "/app/page")
	r1.RemoteAddr = "192.0.2.41:1000"
	allowedRequest(e, httptest.NewRecorder(), r1, "lab", "site", "app/page")
	rw := httptest.NewRecorder()
	r2 := browserRequest("GET", "/app/page")
	r2.RemoteAddr = "192.0.2.41:1001"
	allowedRequest(e, rw, r2, "lab", "site", "app/page")
	checkHeaders("rate", rw)
}

func TestClearanceCookiesSurviveRestartAndWAFLifetimeCapped(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db1, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db1.SavePolicy("owner", "*", `{"waf":"challenge","challengeTTL":1440,"challengeDifficulty":6,"botMode":"challenge","botChallengeDifficulty":6,"rateRules":[{"id":"r","pathPrefix":"/app","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`); err != nil {
		db1.Close()
		t.Fatal(err)
	}
	e1, err := New(db1)
	if err != nil {
		db1.Close()
		t.Fatal(err)
	}
	e1.challenge.difficulty = 6

	ip := netip.MustParseAddr("192.0.2.77")

	// Issue WAF clearance (policy requests 1440m, must be capped to 60m).
	wtok := e1.issueChallengeToken("lab", "site", ip, 6, time.Now())
	wform := url.Values{"token": {wtok}, "nonce": {solveWAFPoWForTest(t, wtok)}, "redirect": {"/"}}
	wr := httptest.NewRequest("POST", "/.well-known/neosco-challenge", strings.NewReader(wform.Encode()))
	wr.RemoteAddr = "192.0.2.77:6000"
	wr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ww := httptest.NewRecorder()
	allowedRequest(e1, ww, wr, "lab", "site", ".well-known/neosco-challenge")
	wafCookie := ww.Result().Cookies()[0]
	if wafCookie.MaxAge > int(maxWAFChallengeTTL.Seconds()) {
		t.Fatalf("WAF clearance MaxAge=%d exceeds cap %d", wafCookie.MaxAge, int(maxWAFChallengeTTL.Seconds()))
	}

	// Issue Bot clearance.
	btok := e1.challenge.issueToken(challengeKindBot, scope("lab", "site"), ip, 6, botChallengeTTL, time.Now())
	br := scraperRequest("GET", "/docs", "192.0.2.77")
	br.Header.Set(botChallengeHeaderTok, btok)
	br.Header.Set(botChallengeHeaderSol, solvePoWForTest(btok, 6))
	bw := httptest.NewRecorder()
	allowedRequest(e1, bw, br, "lab", "site", "docs")
	botCookie := bw.Result().Cookies()[0]

	// Issue Rate clearance.
	rtok := e1.challenge.issueToken(challengeKindRate, scope("lab", "site"), ip, 6, challengeTokenTTL, time.Now())
	rform := url.Values{"token": {rtok}, "solution": {solvePoWForTest(rtok, 6)}, "returnTo": {"/app"}}
	rr := httptest.NewRequest("POST", "/app?__neosco_challenge=1", strings.NewReader(rform.Encode()))
	rr.RemoteAddr = "192.0.2.77:6001"
	rr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rw := httptest.NewRecorder()
	allowedRequest(e1, rw, rr, "lab", "site", "app")
	rateCookie := rw.Result().Cookies()[0]

	// Simulate launcher restart: close state DB and reopen a fresh Engine.
	if err = db1.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	e2, err := New(db2)
	if err != nil {
		t.Fatal(err)
	}

	// All three clearance cookies must remain valid after restart!
	for range 3 {
		req := scraperRequest("GET", "/app/search?q=%3Cscript%3E", "192.0.2.77")
		req.AddCookie(wafCookie)
		req.AddCookie(botCookie)
		req.AddCookie(rateCookie)
		rec := httptest.NewRecorder()
		if !allowedRequest(e2, rec, req, "lab", "site", "app/search") || rec.Code != http.StatusOK {
			t.Fatalf("expected pre-restart clearance cookies to remain valid after restart, got %d", rec.Code)
		}
	}
	evs := e2.Events(state.Identity{Global: true}, "").Events
	last := evs[len(evs)-1]
	if last.Action != "detected" || last.Reason != "challenge cleared" {
		t.Fatalf("expected action=detected reason='challenge cleared', got %+v", last)
	}
}
