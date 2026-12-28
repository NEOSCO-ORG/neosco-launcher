package traffic

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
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

func solveWAFPoWForTest(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		t.Fatalf("unexpected token format: %q", token)
	}
	seed := parts[0]
	bits, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 1_000_000; n++ {
		nonce := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(seed + ":" + nonce))
		if hasLeadingZeroBits(sum[:], bits) {
			return nonce
		}
	}
	t.Fatalf("failed to solve PoW for bits=%d", bits)
	return ""
}

func extractInputValue(t *testing.T, body, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `"[^>]*value="([^"]*)"`)
	m := re.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("missing input %q in challenge page", name)
	}
	return m[1]
}

func TestWAFPolicyValidationWeakerAndPreview(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Verify weaker() protection ordering: block > challenge > detect > off.
	base := defaults()
	base.WAF = "block"
	challenge := base
	challenge.WAF = "challenge"
	detect := base
	detect.WAF = "detect"
	off := base
	off.WAF = "off"
	if !weaker(base, challenge) || !weaker(challenge, detect) || !weaker(detect, off) {
		t.Fatal("expected block > challenge > detect > off in weaker()")
	}
	if weaker(challenge, base) || weaker(detect, challenge) || weaker(off, detect) {
		t.Fatal("stronger WAF transition flagged as weaker")
	}

	// Verify ruleOverrides weakening detection.
	overridden := base
	overridden.RuleOverrides = map[string]string{"script-element": "detect"}
	if !weaker(base, overridden) {
		t.Fatal("weakening a curated rule via ruleOverrides should flag weaker()")
	}

	// Verify challengeFallback weakening detection.
	fbBlock := challenge
	fbBlock.ChallengeFallback = "block"
	fbDetect := challenge
	fbDetect.ChallengeFallback = "detect"
	if !weaker(fbBlock, fbDetect) || weaker(fbDetect, fbBlock) {
		t.Fatal("challengeFallback weakening check failed")
	}

	// Verify invalid challenge/exception/override configurations are rejected.
	for _, raw := range []string{
		`{"challengeTTL":0}`,
		`{"challengeTTL":1441}`,
		`{"challengeDifficulty":0}`,
		`{"challengeDifficulty":25}`,
		`{"challengeFallback":"allow"}`,
		`{"ruleOverrides":{"BAD_ID":"detect"}}`,
		`{"ruleOverrides":{"script-element":"invalid"}}`,
		`{"wafExceptions":[{}]}`,
		`{"wafExceptions":[{"id":"BAD_ID","paths":["/ok"]}]}`,
		`{"wafExceptions":[{"paths":["relative"]}]}`,
		`{"wafExceptions":[{"methods":["get"]}]}`,
		`{"wafExceptions":[{"sources":["not-an-ip"]}]}`,
		`{"wafExceptions":[{"headers":["Bad Header"]}]}`,
	} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatalf("invalid policy accepted: %s (err=%v)", raw, err)
		}
	}

	// Save block mode at global scope, then preview challenge mode at app scope.
	insp, err := e.Edit("owner", Input{Action: "inspect"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Edit("owner", Input{
		Action:   "save",
		Revision: insp.Revision,
		Settings: Patch{"waf": json.RawMessage(`"block"`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	appInsp, err := e.Edit("owner", Input{Action: "inspect", Environment: "lab", App: "site"})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := e.Edit("owner", Input{
		Action:      "preview",
		Environment: "lab",
		App:         "site",
		Revision:    appInsp.Revision,
		Settings:    Patch{"waf": json.RawMessage(`"challenge"`)},
		Sample:      &Sample{Address: "192.0.2.10", Method: "GET", Path: "/search?q=%3Cscript%3E"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Decision != "challenged" || preview.Warning == "" {
		t.Fatalf("expected challenged decision and weakening warning, got decision=%q warning=%q", preview.Decision, preview.Warning)
	}

	// Preview with a structured exception suppressing script-element on /search?q=...
	previewEx, err := e.Edit("owner", Input{
		Action:      "preview",
		Environment: "lab",
		App:         "site",
		Revision:    appInsp.Revision,
		Settings: Patch{
			"waf": json.RawMessage(`"challenge"`),
			"wafExceptions": json.RawMessage(`[{
				"id":"allow-search-q",
				"paths":["/search"],
				"ruleIds":["script-element"],
				"params":["q"]
			}]`),
		},
		Sample: &Sample{Address: "192.0.2.10", Method: "GET", Path: "/search?q=%3Cscript%3E"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(previewEx.Decision, "allowed") || !strings.Contains(previewEx.Decision, "allow-search-q") {
		t.Fatalf("expected allowed with exception reason, got %q", previewEx.Decision)
	}

	// Backward compatibility: ValidateTransfer with legacy exclude list.
	portable := state.Portable{
		Key: "lab",
		Overrides: []state.ScopedSettings{
			{App: "site", Policy: json.RawMessage(`{"waf":"block","exclude":["/health"]}`)},
		},
	}
	if err := e.ValidateTransfer(portable); err != nil {
		t.Fatalf("legacy exclude transfer failed: %v", err)
	}
}

func TestChallengeFlowClearanceAndCookieSecurity(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SavePolicy("owner", "*", `{"waf":"challenge","challengeDifficulty":8,"challengeTTL":10,"banAfter":1}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Browser HTML GET triggers PoW interstitial.
	req := httptest.NewRequest("GET", "/lab/site/search?q=%3Cscript%3E", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	w := httptest.NewRecorder()
	if allowedRequest(e, w, req, "lab", "site", "search") {
		t.Fatal("expected request to be challenged")
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("got status %d want 403", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store, got %q", w.Header().Get("Cache-Control"))
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src 'nonce-") {
		t.Fatalf("unexpected CSP: %q", csp)
	}
	body := w.Body.String()
	if !strings.Contains(body, `action="/lab/site/.well-known/neosco-challenge"`) {
		t.Fatalf("expected mount-prefixed verify action in HTML: %s", body)
	}
	if strings.Contains(body, "https://") || strings.Contains(body, "http://") {
		t.Fatal("challenge page must not reference external URLs")
	}
	token := extractInputValue(t, body, "token")
	nonce := solveWAFPoWForTest(t, token)

	// 2. Bad nonce fails verification and must NOT trigger a ban even with banAfter: 1.
	badForm := url.Values{"token": {token}, "nonce": {"wrong"}, "redirect": {"/lab/site/search?q=%3Cscript%3E"}}
	badReq := httptest.NewRequest("POST", "/lab/site/.well-known/neosco-challenge", strings.NewReader(badForm.Encode()))
	badReq.RemoteAddr = "192.0.2.10:1234"
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badW := httptest.NewRecorder()
	if allowedRequest(e, badW, badReq, "lab", "site", ".well-known/neosco-challenge") {
		t.Fatal("bad challenge solution should not be admitted")
	}
	if badW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad solution, got %d", badW.Code)
	}
	if len(e.Blocklist(state.Identity{Global: true}, time.Now())) != 0 {
		t.Fatal("challenge failure must never trigger an automatic IP ban")
	}

	// 3. Valid solution sets signed HttpOnly SameSite=Lax cookie and redirects safely.
	goodForm := url.Values{"token": {token}, "nonce": {nonce}, "redirect": {"/lab/site/search?q=%3Cscript%3E"}}
	goodReq := httptest.NewRequest("POST", "/lab/site/.well-known/neosco-challenge", strings.NewReader(goodForm.Encode()))
	goodReq.RemoteAddr = "192.0.2.10:1234"
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodW := httptest.NewRecorder()
	if allowedRequest(e, goodW, goodReq, "lab", "site", ".well-known/neosco-challenge") {
		t.Fatal("verify endpoint should handle response directly")
	}
	if goodW.Code != http.StatusSeeOther || goodW.Header().Get("Location") != "/lab/site/search?q=%3Cscript%3E" {
		t.Fatalf("unexpected redirect: status=%d location=%q", goodW.Code, goodW.Header().Get("Location"))
	}
	wantCookieHTTP := clearanceCookieNameFor(challengeKindWAF, scope("lab", "site"), false)
	wantCookieHTTPS := clearanceCookieNameFor(challengeKindWAF, scope("lab", "site"), true)
	cookies := goodW.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != wantCookieHTTP || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected clearance cookie: %+v", cookies)
	}
	clearance := cookies[0]

	// 4. Open-redirect attempt on verify endpoint (with a fresh PoW token) is sanitized to "/".
	token2 := e.issueChallengeToken("lab", "site", netip.MustParseAddr("192.0.2.10"), 8, time.Now())
	nonce2 := solveWAFPoWForTest(t, token2)
	openForm := url.Values{"token": {token2}, "nonce": {nonce2}, "redirect": {"//evil.example/phish"}}
	openReq := httptest.NewRequest("POST", "/lab/site/.well-known/neosco-challenge", strings.NewReader(openForm.Encode()))
	openReq.RemoteAddr = "192.0.2.10:1234"
	openReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	openReq.TLS = &tls.ConnectionState{}
	openW := httptest.NewRecorder()
	allowedRequest(e, openW, openReq, "lab", "site", ".well-known/neosco-challenge")
	if openW.Code != http.StatusSeeOther || openW.Header().Get("Location") != "/" {
		t.Fatalf("open redirect was not sanitized: %d %q", openW.Code, openW.Header().Get("Location"))
	}
	httpsCookies := openW.Result().Cookies()
	if len(httpsCookies) != 1 || httpsCookies[0].Name != wantCookieHTTPS || !httpsCookies[0].Secure || !httpsCookies[0].HttpOnly {
		t.Fatalf("expected __Host- Secure cookie on HTTPS, got %+v", httpsCookies)
	}

	// 5. Subsequent request with valid clearance cookie skips interstitial and logs action="detected" reason="challenge cleared".
	req2 := httptest.NewRequest("GET", "/lab/site/search?q=%3Cscript%3E", nil)
	req2.RemoteAddr = "192.0.2.10:1234"
	req2.Header.Set("Accept", "text/html")
	req2.AddCookie(clearance)
	w2 := httptest.NewRecorder()
	if !allowedRequest(e, w2, req2, "lab", "site", "search") {
		t.Fatalf("expected cleared request to be allowed, got status %d", w2.Code)
	}
	events := e.Events(state.Identity{Global: true}, "").Events
	last := events[len(events)-1]
	if last.Action != "detected" || last.Reason != "challenge cleared" {
		t.Fatalf("expected action=detected reason='challenge cleared', got %+v", last)
	}

	// 6. Tampered, expired, wrong-scope, and wrong-IP cookies are rejected and re-challenged.
	clientIP := netip.MustParseAddr("192.0.2.10")
	badCookies := []*http.Cookie{
		{Name: wantCookieHTTP, Value: clearance.Value + "tampered"},
		{Name: wantCookieHTTP, Value: e.issueClearanceValue("lab", "site", clientIP, -1, time.Now())},
		{Name: wantCookieHTTP, Value: e.issueClearanceValue("lab", "other", clientIP, 10, time.Now())},
	}
	for i, c := range badCookies {
		r := httptest.NewRequest("GET", "/lab/site/search?q=%3Cscript%3E", nil)
		r.RemoteAddr = "192.0.2.10:1234"
		r.Header.Set("Accept", "text/html")
		r.AddCookie(c)
		rec := httptest.NewRecorder()
		if allowedRequest(e, rec, r, "lab", "site", "search") || rec.Code != http.StatusForbidden {
			t.Fatalf("bad cookie %d should be re-challenged, got status %d", i, rec.Code)
		}
	}
	// Wrong IP with valid cookie for 192.0.2.10:
	wrongIP := httptest.NewRequest("GET", "/lab/site/search?q=%3Cscript%3E", nil)
	wrongIP.RemoteAddr = "192.0.2.99:1234"
	wrongIP.Header.Set("Accept", "text/html")
	wrongIP.AddCookie(clearance)
	recWrongIP := httptest.NewRecorder()
	if allowedRequest(e, recWrongIP, wrongIP, "lab", "site", "search") || recWrongIP.Code != http.StatusForbidden {
		t.Fatalf("wrong-IP cookie should be re-challenged, got status %d", recWrongIP.Code)
	}
}

func TestChallengeFallbackNonBrowser(t *testing.T) {
	for _, tc := range []struct {
		fallback   string
		method     string
		accept     string
		wantAllow  bool
		wantStatus int
		wantAction string
	}{
		{"detect", "GET", "application/json", true, 200, "detected"},
		{"block", "GET", "application/json", false, 403, "blocked"},
		{"detect", "POST", "text/html", true, 200, "detected"},
		{"block", "POST", "text/html", false, 403, "blocked"},
	} {
		db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
		if err != nil {
			t.Fatal(err)
		}
		if err = db.SavePolicy("owner", "*", `{"waf":"challenge","challengeFallback":"`+tc.fallback+`","banAfter":1}`); err != nil {
			t.Fatal(err)
		}
		e, err := New(db)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(tc.method, "/api?q=%3Cscript%3E", nil)
		r.RemoteAddr = "192.0.2.10:5000"
		r.Header.Set("Accept", tc.accept)
		w := httptest.NewRecorder()
		allowed := allowedRequest(e, w, r, "lab", "api", "api")
		if allowed != tc.wantAllow || w.Code != tc.wantStatus {
			t.Fatalf("%+v: allowed=%v status=%d", tc, allowed, w.Code)
		}
		if tc.accept == "application/json" && strings.Contains(w.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("JSON client received HTML response: %q", w.Header().Get("Content-Type"))
		}
		if tc.fallback == "block" && tc.accept == "application/json" && !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("expected JSON 403, got %q", w.Header().Get("Content-Type"))
		}
		ev := e.Events(state.Identity{Global: true}, "").Events
		if len(ev) != 1 || ev[0].Action != tc.wantAction {
			t.Fatalf("%+v: unexpected events %+v", tc, ev)
		}
		if len(e.Blocklist(state.Identity{Global: true}, time.Now())) != 0 {
			t.Fatalf("%+v: challenge fallback must never trigger IP ban", tc)
		}
		db.Close()
	}
}

func TestStructuredWAFExceptionsAndBodyReplay(t *testing.T) {
	policyJSON := `{
		"waf": "block",
		"wafExceptions": [
			{
				"id": "editorial-body",
				"methods": ["POST"],
				"paths": ["glob:/api/posts/*"],
				"ruleIds": ["script-element"],
				"params": ["body"],
				"sources": ["10.0.0.0/8"]
			},
			{
				"id": "debug-header",
				"headers": ["X-Editorial-Html"],
				"ruleIds": ["script-element"]
			}
		]
	}`
	e := &Engine{layers: map[string]string{"*": policyJSON}, cache: map[string]*policy{}}

	// 1. Exact scoped exception suppresses script-element in JSON body field from 10.0.0.0/8.
	payload := `{"body":"<script>alert(1)</script>","title":"Safe Title"}`
	r := httptest.NewRequest("POST", "/api/posts/42", strings.NewReader(payload))
	r.RemoteAddr = "10.1.2.3:4444"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	if !allowedRequest(e, w, r, "lab", "app", "api/posts/42") {
		t.Fatalf("expected scoped exception to allow request, got %d", w.Code)
	}
	replayed, err := io.ReadAll(r.Body)
	if err != nil || string(replayed) != payload {
		t.Fatalf("body replay corrupted: got %q", string(replayed))
	}
	ev := e.Events(state.Identity{Global: true}, "").Events
	if len(ev) != 1 || len(ev[0].Exceptions) != 1 || ev[0].Exceptions[0] != "editorial-body" {
		t.Fatalf("expected editorial-body exception logged, got %+v", ev)
	}
	rawEv, _ := json.Marshal(ev)
	if strings.Contains(string(rawEv), "alert(1)") || strings.Contains(string(rawEv), "Safe Title") {
		t.Fatal("sensitive body values leaked into event")
	}

	// 2. sql-union in the SAME body field is still caught!
	rSQL := httptest.NewRequest("POST", "/api/posts/42", strings.NewReader(`{"body":"UNION SELECT password FROM users"}`))
	rSQL.RemoteAddr = "10.1.2.3:4444"
	rSQL.Header.Set("Content-Type", "application/json")
	wSQL := httptest.NewRecorder()
	if allowedRequest(e, wSQL, rSQL, "lab", "app", "api/posts/42") || wSQL.Code != 403 {
		t.Fatalf("sql-union should still be blocked, got %d", wSQL.Code)
	}

	// 3. script-element in another JSON field ("title") is still caught!
	rOtherParam := httptest.NewRequest("POST", "/api/posts/42", strings.NewReader(`{"body":"ok","title":"<script>x</script>"}`))
	rOtherParam.RemoteAddr = "10.1.2.3:4444"
	rOtherParam.Header.Set("Content-Type", "application/json")
	wOtherParam := httptest.NewRecorder()
	if allowedRequest(e, wOtherParam, rOtherParam, "lab", "app", "api/posts/42") || wOtherParam.Code != 403 {
		t.Fatalf("other param should still be blocked, got %d", wOtherParam.Code)
	}

	// 4. Outside source CIDR 10.0.0.0/8 is still caught!
	rOutsideIP := httptest.NewRequest("POST", "/api/posts/42", strings.NewReader(payload))
	rOutsideIP.RemoteAddr = "192.0.2.50:4444"
	rOutsideIP.Header.Set("Content-Type", "application/json")
	wOutsideIP := httptest.NewRecorder()
	if allowedRequest(e, wOutsideIP, rOutsideIP, "lab", "app", "api/posts/42") || wOutsideIP.Code != 403 {
		t.Fatalf("outside source IP should still be blocked, got %d", wOutsideIP.Code)
	}

	// 5. Header exception suppresses script-element in X-Editorial-Html only.
	rHdrOK := httptest.NewRequest("GET", "/page", nil)
	rHdrOK.RemoteAddr = "192.0.2.50:4444"
	rHdrOK.Header.Set("X-Editorial-Html", "<script>ok</script>")
	wHdrOK := httptest.NewRecorder()
	if !allowedRequest(e, wHdrOK, rHdrOK, "lab", "app", "page") {
		t.Fatalf("header exception should allow request, got %d", wHdrOK.Code)
	}
	rHdrBad := httptest.NewRequest("GET", "/page", nil)
	rHdrBad.RemoteAddr = "192.0.2.50:4444"
	rHdrBad.Header.Set("X-Other-Header", "<script>bad</script>")
	wHdrBad := httptest.NewRecorder()
	if allowedRequest(e, wHdrBad, rHdrBad, "lab", "app", "page") || wHdrBad.Code != 403 {
		t.Fatalf("non-exempt header should still be blocked, got %d", wHdrBad.Code)
	}
}

func TestRuleOverridesIndependentEnforcement(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*": `{"waf":"block","ruleOverrides":{"script-element":"detect","active-uri":"off"}}`,
		},
		cache: map[string]*policy{},
	}

	// script-element is overridden to detect -> allowed with detected action.
	r1 := httptest.NewRequest("GET", "/?q=%3Cscript%3E", nil)
	r1.RemoteAddr = "192.0.2.10:1234"
	w1 := httptest.NewRecorder()
	if !allowedRequest(e, w1, r1, "lab", "app", "") {
		t.Fatalf("expected detect-overridden script-element to be allowed, got %d", w1.Code)
	}

	// sql-union is NOT overridden -> still blocked.
	r2 := httptest.NewRequest("GET", "/?q=union+select+1", nil)
	r2.RemoteAddr = "192.0.2.10:1234"
	w2 := httptest.NewRecorder()
	if allowedRequest(e, w2, r2, "lab", "app", "") || w2.Code != 403 {
		t.Fatalf("expected non-overridden sql-union to be blocked, got %d", w2.Code)
	}

	// active-uri is overridden to off -> not even detected (score 0).
	r3 := httptest.NewRequest("GET", "/?q=javascript:alert(1)", nil)
	r3.RemoteAddr = "192.0.2.10:1234"
	w3 := httptest.NewRecorder()
	if !allowedRequest(e, w3, r3, "lab", "app", "") {
		t.Fatalf("expected off-overridden active-uri to be allowed, got %d", w3.Code)
	}
	ev := e.Events(state.Identity{Global: true}, "").Events
	if len(ev) != 3 || ev[0].Action != "detected" || ev[1].Action != "blocked" || ev[2].Action != "allowed" || ev[2].Score != 0 {
		t.Fatalf("unexpected override events: %+v", ev)
	}
}
