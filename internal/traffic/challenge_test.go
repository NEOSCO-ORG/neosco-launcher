package traffic

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func solvePoWForTest(token string, difficulty int) string {
	seed := strings.Split(token, ".")[0]
	for n := 0; ; n++ {
		sol := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(seed + ":" + sol))
		if hasLeadingZeroBits(sum[:], difficulty) {
			return sol
		}
	}
}

func TestProofOfWorkChallengeFlowAndBrowserFallback(t *testing.T) {
	e := &Engine{
		cache:     map[string]*policy{},
		challenge: challengeService{difficulty: 8}, // fast deterministic PoW for unit tests
		layers: map[string]string{
			"*": `{"manageCors":true,"origins":["https://app.example"],"rateRules":[{"id":"chal","pathPrefix":"/app","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`,
		},
	}

	// 1. First browser request succeeds.
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest("GET", "/app/dashboard?tab=1", nil)
	r1.RemoteAddr = "192.0.2.20:4000"
	r1.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if !allowedRequest(e, w1, r1, "lab", "one", "app/dashboard") || w1.Code != 200 {
		t.Fatalf("first browser request failed: %d", w1.Code)
	}

	// 2. Non-browser API request breaching the challenge rule receives HTTP 429 JSON (NOT HTML interstitial) with RateLimit-* and Retry-After headers.
	wAPI := httptest.NewRecorder()
	rAPI := httptest.NewRequest("GET", "/app/dashboard", nil)
	rAPI.RemoteAddr = "192.0.2.20:4001"
	rAPI.Header.Set("Accept", "application/json")
	if allowedRequest(e, wAPI, rAPI, "lab", "one", "app/dashboard") || wAPI.Code != 429 {
		t.Fatalf("expected 429 for API client, got %d", wAPI.Code)
	}
	if !strings.Contains(wAPI.Header().Get("Content-Type"), "application/json") ||
		wAPI.Header().Get("RateLimit-Limit") != "1" ||
		wAPI.Header().Get("RateLimit-Remaining") != "0" ||
		wAPI.Header().Get("RateLimit-Reset") == "" ||
		wAPI.Header().Get("Retry-After") == "" {
		t.Fatalf("missing API 429 headers: %v", wAPI.Header())
	}

	// 3. CORS preflight never receives an HTML challenge interstitial.
	wPre := httptest.NewRecorder()
	rPre := httptest.NewRequest("OPTIONS", "/app/dashboard", nil)
	rPre.RemoteAddr = "192.0.2.20:4002"
	rPre.Header.Set("Origin", "https://app.example")
	rPre.Header.Set("Access-Control-Request-Method", "GET")
	rPre.Header.Set("Accept", "text/html")
	e.Admit(wPre, rPre, "lab", "one", "app/dashboard")
	if strings.Contains(wPre.Body.String(), "pow-form") {
		t.Fatal("CORS preflight received challenge interstitial")
	}

	// 4. Browser request breaching the challenge rule receives the local PoW interstitial.
	wChal := httptest.NewRecorder()
	rChal := httptest.NewRequest("GET", "/app/dashboard?tab=1", nil)
	rChal.RemoteAddr = "192.0.2.20:4003"
	rChal.Header.Set("Accept", "text/html,application/xhtml+xml")
	if allowedRequest(e, wChal, rChal, "lab", "one", "app/dashboard") || wChal.Code != 429 {
		t.Fatalf("expected 429 challenge interstitial, got %d", wChal.Code)
	}
	if !strings.Contains(wChal.Header().Get("Content-Type"), "text/html") ||
		!strings.Contains(wChal.Body.String(), `id="pow-form"`) ||
		wChal.Header().Get("RateLimit-Limit") != "1" ||
		wChal.Header().Get("Retry-After") == "" {
		t.Fatalf("invalid challenge interstitial: headers=%v", wChal.Header())
	}

	// Extract token from interstitial HTML.
	re := regexp.MustCompile(`id="pow-token" value="([^"]+)"`)
	m := re.FindStringSubmatch(wChal.Body.String())
	if len(m) != 2 {
		t.Fatalf("failed to extract pow-token from HTML")
	}
	token := m[1]

	// 5. Invalid solution is rejected with 403.
	formBad := url.Values{"token": {token}, "solution": {"invalid-solution"}, "returnTo": {"/app/dashboard?tab=1"}}
	wBad := httptest.NewRecorder()
	rBad := httptest.NewRequest("POST", "/app/dashboard?__neosco_challenge=1", strings.NewReader(formBad.Encode()))
	rBad.RemoteAddr = "192.0.2.20:4004"
	rBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.Admit(wBad, rBad, "lab", "one", "app/dashboard")
	if wBad.Code != 403 {
		t.Fatalf("expected 403 for invalid PoW solution, got %d", wBad.Code)
	}

	// 6. Valid PoW solution sets HttpOnly, SameSite=Lax, app-scoped clearance cookie and redirects via 303.
	sol := solvePoWForTest(token, 8)
	formOK := url.Values{"token": {token}, "solution": {sol}, "returnTo": {"/app/dashboard?tab=1"}}
	wOK := httptest.NewRecorder()
	rOK := httptest.NewRequest("POST", "/app/dashboard?__neosco_challenge=1", strings.NewReader(formOK.Encode()))
	rOK.RemoteAddr = "192.0.2.20:4005"
	rOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.Admit(wOK, rOK, "lab", "one", "app/dashboard")
	if wOK.Code != http.StatusSeeOther || wOK.Header().Get("Location") != "/app/dashboard?tab=1" {
		t.Fatalf("expected 303 redirect, got %d location=%q", wOK.Code, wOK.Header().Get("Location"))
	}
	cookies := wOK.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 clearance cookie, got %d", len(cookies))
	}
	ck := cookies[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge <= 0 || ck.Name != clearanceCookieName("lab/one") {
		t.Fatalf("unexpected clearance cookie attributes: %+v", ck)
	}

	// 7. Retrying the route with the clearance cookie succeeds!
	wRetry := httptest.NewRecorder()
	rRetry := httptest.NewRequest("GET", "/app/dashboard?tab=1", nil)
	rRetry.RemoteAddr = "192.0.2.20:4006"
	rRetry.Header.Set("Accept", "text/html")
	rRetry.AddCookie(ck)
	if !allowedRequest(e, wRetry, rRetry, "lab", "one", "app/dashboard") || wRetry.Code != 200 {
		t.Fatalf("expected cleared browser request to succeed, got %d", wRetry.Code)
	}

	// 8. Replaying the clearance cookie from a different client IP fails (gets challenged again).
	// First exhaust the other IP's 1 token.
	wOther1 := httptest.NewRecorder()
	rOther1 := httptest.NewRequest("GET", "/app/dashboard", nil)
	rOther1.RemoteAddr = "192.0.2.21:5000"
	rOther1.Header.Set("Accept", "text/html")
	allowedRequest(e, wOther1, rOther1, "lab", "one", "app/dashboard")

	wOther2 := httptest.NewRecorder()
	rOther2 := httptest.NewRequest("GET", "/app/dashboard", nil)
	rOther2.RemoteAddr = "192.0.2.21:5001"
	rOther2.Header.Set("Accept", "text/html")
	rOther2.AddCookie(ck)
	if allowedRequest(e, wOther2, rOther2, "lab", "one", "app/dashboard") || wOther2.Code != 429 {
		t.Fatalf("clearance cookie replay from different IP should not pass, got %d", wOther2.Code)
	}

	// 9. Replaying lab/one's clearance cookie on sibling app lab/two does not bypass lab/two's challenge.
	wSib1 := httptest.NewRecorder()
	rSib1 := httptest.NewRequest("GET", "/app/dashboard", nil)
	rSib1.RemoteAddr = "192.0.2.20:6000"
	rSib1.Header.Set("Accept", "text/html")
	allowedRequest(e, wSib1, rSib1, "lab", "two", "app/dashboard")

	wSib2 := httptest.NewRecorder()
	rSib2 := httptest.NewRequest("GET", "/app/dashboard", nil)
	rSib2.RemoteAddr = "192.0.2.20:6001"
	rSib2.Header.Set("Accept", "text/html")
	rSib2.AddCookie(ck)
	if allowedRequest(e, wSib2, rSib2, "lab", "two", "app/dashboard") || wSib2.Code != 429 {
		t.Fatalf("clearance cookie replay across sibling app should not pass, got %d", wSib2.Code)
	}
}

func TestUpstreamStatusPenaltiesAndOptInBanStrikes(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	for _, app := range []string{"one", "two"} {
		if err = db.ConfigureApp("owner", "lab", app, state.Config{Kind: "static"}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":2,"banMinutes":2,"rateRules":[{"id":"auth","pathPrefix":"/login","rate":5,"burst":5,"windowSeconds":60,"keyBy":"header:X-Session","action":"block"}]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	rawSecret := "sensitive-session-token-999"
	sendWithUpstreamStatus := func(app string, upstreamStatus int) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = "192.0.2.88:5000"
		r.Header.Set("X-Session", rawSecret)
		adm := e.Admit(w, r, "lab", app, "login")
		if adm == nil {
			return w.Code
		}
		defer adm.Close()
		res := &http.Response{StatusCode: upstreamStatus, Header: make(http.Header)}
		_ = adm.ModifyResponse(res)
		// Calling ObserveStatus a second time must be a no-op (idempotent).
		adm.ObserveStatus(upstreamStatus)
		return 200
	}

	// Burst is 5. Each 401 consumes 1 admission token + 2 penalty tokens = 3 tokens.
	// Request 1: 5 -> 4 -> 2 tokens remaining.
	if code := sendWithUpstreamStatus("one", 401); code != 200 {
		t.Fatalf("req 1 expected 200, got %d", code)
	}
	// Request 2: 2 -> 1 -> -1 tokens (exhausted! triggers strike 1).
	if code := sendWithUpstreamStatus("one", 401); code != 200 {
		t.Fatalf("req 2 expected 200, got %d", code)
	}
	// Request 3: immediately blocked with 429 due to drained penalty tokens!
	if code := sendWithUpstreamStatus("one", 200); code != 429 {
		t.Fatalf("req 3 expected 429 after 401 penalties, got %d", code)
	}

	// Verify structured events were recorded and contain NO raw header value.
	admin := state.Identity{Username: "owner", Global: true}
	win := e.Events(admin, "")
	foundPenalty := false
	for _, ev := range win.Events {
		if strings.Contains(ev.Reason, rawSecret) || strings.Contains(ev.Client, rawSecret) {
			t.Fatalf("raw header secret leaked into event: %+v", ev)
		}
		if ev.Stage == "rate" && strings.Contains(ev.Reason, "upstream 401 penalty") {
			foundPenalty = true
		}
	}
	if !foundPenalty {
		t.Fatalf("expected upstream 401 penalty event in %+v", win.Events)
	}

	// Trigger a second exhausted error strike on a fresh key to verify opt-in app-scoped ban.
	// Use 403 + 404 (since upstream 5xx errors must never drain tokens or trigger bans).
	wA := httptest.NewRecorder()
	rA := httptest.NewRequest("POST", "/login", nil)
	rA.RemoteAddr = "192.0.2.88:5001"
	rA.Header.Set("X-Session", "second-session")
	a1 := e.Admit(wA, rA, "lab", "one", "login")
	if a1 == nil {
		t.Fatalf("expected admit for second session, got %d", wA.Code)
	}
	a1.ObserveStatus(403) // 5 -> 4 -> 2
	a1.Close()

	wB := httptest.NewRecorder()
	rB := httptest.NewRequest("POST", "/login", nil)
	rB.RemoteAddr = "192.0.2.88:5002"
	rB.Header.Set("X-Session", "second-session")
	a2 := e.Admit(wB, rB, "lab", "one", "login")
	if a2 == nil {
		t.Fatalf("expected admit for second session #2, got %d", wB.Code)
	}
	a2.ObserveStatus(404) // 2 -> 1 -> 0 (exhausted -> strike 2 == banAfter -> app-scoped ban!)
	a2.Close()

	// IP is now banned on lab/one (403) but still allowed on sibling lab/two (200)!
	wBanned := httptest.NewRecorder()
	rBanned := httptest.NewRequest("GET", "/", nil)
	rBanned.RemoteAddr = "192.0.2.88:5003"
	if allowedRequest(e, wBanned, rBanned, "lab", "one", "") || wBanned.Code != 403 {
		t.Fatalf("expected 403 temporary ban on lab/one, got %d", wBanned.Code)
	}
	wSib := httptest.NewRecorder()
	rSib := httptest.NewRequest("GET", "/", nil)
	rSib.RemoteAddr = "192.0.2.88:5004"
	if !allowedRequest(e, wSib, rSib, "lab", "two", "") || wSib.Code != 200 {
		t.Fatalf("expected sibling lab/two to stay unaffected, got %d", wSib.Code)
	}
	if list := e.Blocklist(admin, time.Now()); len(list) != 1 || list[0].App != "one" || list[0].RuleID != "rate:auth" {
		t.Fatalf("expected 1 app-scoped ban on lab/one attributed to rate:auth, got %+v", list)
	}
}

func TestDetectModeNeverBansOnUpstreamErrors(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "one", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab", `{"banAfter":1,"rateRules":[{"id":"det","pathPrefix":"/","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"detect"}]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/missing", nil)
		r.RemoteAddr = "192.0.2.77:5000"
		adm := e.Admit(w, r, "lab", "one", "missing")
		if adm == nil {
			t.Fatalf("detect mode blocked request with %d", w.Code)
		}
		adm.ObserveStatus(404)
		adm.Close()
	}
	admin := state.Identity{Username: "owner", Global: true}
	if list := e.Blocklist(admin, time.Now()); len(list) != 0 {
		t.Fatalf("detect mode must never issue bans, got %+v", list)
	}
}

func TestClearedClientBoundedPostChallengeCap(t *testing.T) {
	e := &Engine{
		cache:     map[string]*policy{},
		challenge: challengeService{difficulty: 8},
		layers: map[string]string{
			"*": `{"rateRules":[{"id":"chal","pathPrefix":"/app","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]}`,
		},
	}

	// Exhaust initial burst (1) and trigger PoW challenge.
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest("GET", "/app/home", nil)
	r1.RemoteAddr = "192.0.2.30:4000"
	r1.Header.Set("Accept", "text/html")
	if !allowedRequest(e, w1, r1, "lab", "one", "app/home") {
		t.Fatalf("initial request failed: %d", w1.Code)
	}

	wChal := httptest.NewRecorder()
	rChal := httptest.NewRequest("GET", "/app/home", nil)
	rChal.RemoteAddr = "192.0.2.30:4001"
	rChal.Header.Set("Accept", "text/html")
	if allowedRequest(e, wChal, rChal, "lab", "one", "app/home") || wChal.Code != 429 {
		t.Fatalf("expected 429 challenge interstitial, got %d", wChal.Code)
	}

	re := regexp.MustCompile(`id="pow-token" value="([^"]+)"`)
	m := re.FindStringSubmatch(wChal.Body.String())
	if len(m) != 2 {
		t.Fatalf("failed to extract pow-token")
	}
	sol := solvePoWForTest(m[1], 8)
	form := url.Values{"token": {m[1]}, "solution": {sol}, "returnTo": {"/app/home"}}
	wSubmit := httptest.NewRecorder()
	rSubmit := httptest.NewRequest("POST", "/app/home?__neosco_challenge=1", strings.NewReader(form.Encode()))
	rSubmit.RemoteAddr = "192.0.2.30:4002"
	rSubmit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.Admit(wSubmit, rSubmit, "lab", "one", "app/home")
	if wSubmit.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid challenge submission, got %d", wSubmit.Code)
	}
	ck := wSubmit.Result().Cookies()[0]

	// Cleared client receives elevated headroom (burst * clearedRateMultiplier = 4) and is throttled on the 5th request.
	for i := range clearedRateMultiplier {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/app/home", nil)
		r.RemoteAddr = "192.0.2.30:4010"
		r.Header.Set("Accept", "text/html")
		r.AddCookie(ck)
		if !allowedRequest(e, w, r, "lab", "one", "app/home") || w.Code != 200 {
			t.Fatalf("cleared request %d expected 200, got %d", i+1, w.Code)
		}
	}

	wOver := httptest.NewRecorder()
	rOver := httptest.NewRequest("GET", "/app/home", nil)
	rOver.RemoteAddr = "192.0.2.30:4011"
	rOver.Header.Set("Accept", "text/html")
	rOver.AddCookie(ck)
	if allowedRequest(e, wOver, rOver, "lab", "one", "app/home") || wOver.Code != 429 {
		t.Fatalf("expected cleared client exceeding bounded cap to be throttled with 429, got %d", wOver.Code)
	}
	if wOver.Header().Get("RateLimit-Limit") != strconv.Itoa(clearedRateMultiplier) ||
		wOver.Header().Get("RateLimit-Remaining") != "0" ||
		wOver.Header().Get("Retry-After") == "" {
		t.Fatalf("unexpected rate limit headers on cleared throttle: %v", wOver.Header())
	}
}

func TestMidnightUTCSecretOverlapForChallengeAndClearance(t *testing.T) {
	var l limiter
	cs := challengeService{difficulty: 8}
	appScope := "lab/one"
	ip := netip.MustParseAddr("192.0.2.44")

	beforeMidnight := time.Date(2026, time.June, 15, 23, 59, 0, 0, time.UTC)
	afterMidnight := time.Date(2026, time.June, 16, 0, 1, 0, 0, time.UTC)
	afterGrace := time.Date(2026, time.June, 16, 0, 15, 0, 0, time.UTC)

	// Issue challenge token and clearance cookie at 23:59 UTC.
	_ = l.clientKeyHash(appScope, ip, beforeMidnight)
	token := cs.issueToken(challengeKindRate, appScope, ip, 8, challengeTokenTTL, beforeMidnight)
	sol := solvePoWForTest(token, 8)
	cookie := cs.issueClearanceCookie(nil, nil, "", challengeKindRate, appScope, ip, clearanceCookieTTL, beforeMidnight)

	// At 00:01 UTC, dailySecret rotates to the new day's key while retaining the previous day's key.
	hashesAfter := l.clientKeyHashes(appScope, ip, afterMidnight)
	if len(hashesAfter) != 2 || hashesAfter[0] == hashesAfter[1] {
		t.Fatalf("expected current and previous day hashes during grace window, got %v", hashesAfter)
	}
	if !cs.verifySolution(challengeKindRate, appScope, ip, 8, token, sol, afterMidnight) {
		t.Fatal("challenge token issued at 23:59 UTC failed verification at 00:01 UTC")
	}

	req := httptest.NewRequest("GET", "/app", nil)
	req.AddCookie(cookie)
	if !cs.hasValidClearance(req, challengeKindRate, appScope, ip, clearanceCookieTTL, afterMidnight) {
		t.Fatal("clearance cookie issued at 23:59 UTC failed verification at 00:01 UTC")
	}

	// After the grace window ends, only the current day's hash is returned and the clearance cookie has expired.
	hashesLater := l.clientKeyHashes(appScope, ip, afterGrace)
	if len(hashesLater) != 1 {
		t.Fatalf("expected only current day hash after grace window, got %d", len(hashesLater))
	}
	if cs.hasValidClearance(req, challengeKindRate, appScope, ip, clearanceCookieTTL, afterGrace) {
		t.Fatal("expired clearance cookie should not verify after grace window")
	}
}

func TestUpstream5xxIgnoredAndTargetedPenaltyMetadata(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "one", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab", `{
		"banAfter": 1,
		"banMinutes": 2,
		"perMinute": 20,
		"pathLimits": ["10 /api"],
		"rateRules": [
			{"id": "login-rule", "pathPrefix": "/api/login", "methods": ["POST"], "rate": 3, "burst": 3, "windowSeconds": 60, "keyBy": "ip", "action": "block"}
		]
	}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Upstream 500 and 503 responses must never drain tokens or trigger strikeRate bans.
	ip5xx := "192.0.2.91:5000"
	for i, code := range []int{500, 503, 500} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://app.example.test/api/login", nil)
		r.RemoteAddr = ip5xx
		adm := e.Admit(w, r, "lab", "one", "api/login")
		if adm == nil {
			t.Fatalf("5xx request %d unexpectedly blocked with %d", i+1, w.Code)
		}
		adm.ObserveStatus(code)
		adm.Close()
	}
	admin := state.Identity{Username: "owner", Global: true}
	if list := e.Blocklist(admin, time.Now()); len(list) != 0 {
		t.Fatalf("upstream 5xx must never trigger bans, got %+v", list)
	}
	win := e.Events(admin, "")
	for _, ev := range win.Events {
		if ev.Stage == "rate" && strings.Contains(ev.Reason, "penalty") {
			t.Fatalf("upstream 5xx must not record penalty event: %+v", ev)
		}
	}

	// 2. Upstream 401 penalty drains ONLY the most specific matched rule target (login-rule),
	// leaving perMinute and pathLimits untouched, and records complete metadata on exhaustion.
	ip401 := "192.0.2.92:5000"
	wA := httptest.NewRecorder()
	rA := httptest.NewRequest("POST", "https://app.example.test/api/login", nil)
	rA.RemoteAddr = ip401
	admA := e.Admit(wA, rA, "lab", "one", "api/login")
	if admA == nil {
		t.Fatalf("expected admit for 401 test, got %d", wA.Code)
	}
	// Burst for login-rule is 3: admit consumes 1 (2 left), 401 penalty drains 2 (0 left -> exhausted!).
	admA.ObserveStatus(401)
	admA.Close()

	// Verify perMinute (burst 20 -> 19) and pathLimits /api (burst 10 -> 9) were NOT penalized!
	tblPerMin := e.rates.tableFor("lab")
	tblPerMin.mu.Lock()
	perMinTokens := tblPerMin.exact["ip:192.0.2.92"].tokens
	tblPerMin.mu.Unlock()
	if perMinTokens < 18.5 {
		t.Fatalf("perMinute quota was unexpectedly drained by login-rule penalty: tokens=%v", perMinTokens)
	}
	tblPath := e.rates.tableFor("lab/one:/api")
	tblPath.mu.Lock()
	pathTokens := tblPath.exact["ip:192.0.2.92"].tokens
	tblPath.mu.Unlock()
	if pathTokens < 8.5 {
		t.Fatalf("pathLimits quota was unexpectedly drained by login-rule penalty: tokens=%v", pathTokens)
	}

	// Verify the exhaustion/ban event has non-empty Method, Path, Host, upstream Status, and exact rule ID.
	win2 := e.Events(admin, "")
	foundExhaust := false
	for _, ev := range win2.Events {
		if ev.Stage == "rate" && ev.Status == 401 {
			foundExhaust = true
			if ev.Method != "POST" || ev.Path != "/api/login" || ev.Host != "app.example.test" {
				t.Fatalf("exhaustion event missing request metadata: %+v", ev)
			}
			if len(ev.Matches) == 0 || ev.Matches[0].ID != "rate:login-rule" {
				t.Fatalf("exhaustion event missing exact rule ID: %+v", ev)
			}
		}
	}
	if !foundExhaust {
		t.Fatalf("expected exhaustion event with Status=401 in %+v", win2.Events)
	}
	if list := e.Blocklist(admin, time.Now()); len(list) != 1 || list[0].RuleID != "rate:login-rule" {
		t.Fatalf("expected ban attributed to exact rule ID rate:login-rule, got %+v", list)
	}
}
