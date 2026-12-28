package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func browserRequest(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = "192.0.2.50:4321"
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Site", "none")
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.Header.Set("Sec-Ch-Ua", `"Chromium";v="125", "Not.A/Brand";v="24"`)
	return r
}

func scraperRequest(method, target, ip string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = ip + ":4321"
	r.Header.Set("User-Agent", "curl/8.5.0")
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Cookie", "secret-session=private-cookie-value")
	r.Header.Set("Authorization", "Bearer private-token")
	return r
}

func TestLegacySixStageMigrationAndWeakerWarnings(t *testing.T) {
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
	// Persist a legacy six-stage policy without "bot".
	if err = db.SavePolicy("owner", "*", `{"stages":["address","method","path","country","rate","waf"],"botMode":"block","botThreshold":40,"botExclude":["/healthz"],"verifiedBots":["googlebot"],"botThrottlePerMinute":5,"botBanAfter":2}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	view, err := e.Edit("owner", Input{Action: "inspect", Environment: "lab", App: "site"})
	if err != nil || view.Invalid {
		t.Fatalf("legacy 6-stage policy failed to load: view=%+v err=%v", view, err)
	}
	wantStages := []string{"address", "method", "path", "country", "rate", "bot", "waf"}
	if !slices.Equal(view.Effective.Stages, wantStages) {
		t.Fatalf("stages = %v, want %v", view.Effective.Stages, wantStages)
	}

	// Verify weaker() warnings on child overrides.
	weakerPatches := []string{
		`{"botMode":"detect"}`,
		`{"botMode":"challenge"}`,
		`{"botThreshold":60}`,
		`{"botExclude":["/healthz","/api/"]}`,
		`{"verifiedBots":["googlebot","bingbot"]}`,
		`{"botThrottlePerMinute":20}`,
		`{"botBanAfter":0}`,
		`{"botReverseDns":true}`,
		`{"botExceptions":[{"id":"webhook-allow","paths":["prefix:/webhooks/"],"methods":["POST"],"headers":["X-Webhook-Signature"],"sources":["198.51.100.0/24"]}]}`,
	}
	for _, raw := range weakerPatches {
		var patch Patch
		if err = json.Unmarshal([]byte(raw), &patch); err != nil {
			t.Fatal(err)
		}
		preview, err := e.Edit("owner", Input{
			Action:      "preview",
			Environment: "lab",
			App:         "site",
			Revision:    view.Revision,
			Settings:    patch,
		})
		if err != nil {
			t.Fatalf("patch %s failed: %v", raw, err)
		}
		if preview.Warning == "" {
			t.Fatalf("expected weaker warning for patch %s", raw)
		}
	}

	// Invalid bot settings must be rejected.
	for _, raw := range []string{
		`{"botMode":"unknown"}`,
		`{"botThreshold":0}`,
		`{"botThreshold":101}`,
		`{"botThrottlePerMinute":0}`,
		`{"botBanAfter":-1}`,
		`{"botExclude":["relative"]}`,
		`{"verifiedBots":["not-a-bot"]}`,
		`{"botExceptions":[{}]}`,
		`{"botExceptions":[{"id":"BAD_ID","paths":["/ok"]}]}`,
		`{"botExceptions":[{"paths":["relative"]}]}`,
		`{"botExceptions":[{"methods":["get"]}]}`,
		`{"botExceptions":[{"headers":["Bad Header"]}]}`,
		`{"botExceptions":[{"sources":["not-an-ip"]}]}`,
	} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatalf("expected ErrPolicy for %s, got %v", raw, err)
		}
	}
}

func TestBotHeuristicScoringAndRedaction(t *testing.T) {
	// Normal browser scores 0.
	if matches, score := scoreBot(browserRequest("GET", "/"), ""); score != 0 || len(matches) != 0 {
		t.Fatalf("normal browser scored %d (%v)", score, matches)
	}

	// Forged Chrome UA missing browser headers scores >= 50.
	forged := httptest.NewRequest("GET", "/", nil)
	forged.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36")
	if _, score := scoreBot(forged, ""); score < 50 {
		t.Fatalf("forged browser UA scored only %d", score)
	}

	// Headless UA scores >= 50.
	headless := browserRequest("GET", "/")
	headless.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/125.0.0.0 Safari/537.36")
	if _, score := scoreBot(headless, ""); score < 50 {
		t.Fatalf("headless browser scored only %d", score)
	}

	// HTTP/1.0 with modern browser UA adds protocol mismatch signal.
	protoMismatch := browserRequest("GET", "/")
	protoMismatch.ProtoMajor, protoMismatch.ProtoMinor = 1, 0
	matches, score := scoreBot(protoMismatch, "")
	if score < 25 || !slices.ContainsFunc(matches, func(m Match) bool { return m.ID == "bot-protocol-mismatch" }) {
		t.Fatalf("expected protocol mismatch signal, got score=%d matches=%v", score, matches)
	}

	// Detect mode records action="detected", stage="bot", signal IDs, and never leaks raw headers/cookies.
	e := &Engine{layers: map[string]string{"*": `{}`}, cache: map[string]*policy{}}
	w := httptest.NewRecorder()
	r := scraperRequest("GET", "/catalog", "192.0.2.55")
	if !allowedRequest(e, w, r, "lab", "site", "catalog") || w.Code != 200 {
		t.Fatalf("detect mode should allow request, got code=%d", w.Code)
	}
	win := e.Events(state.Identity{Global: true}, "")
	if len(win.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(win.Events))
	}
	ev := win.Events[0]
	if ev.Action != "detected" || ev.Stage != "bot" || ev.Score < 50 || len(ev.Matches) == 0 {
		t.Fatalf("unexpected detect event: %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	for _, secret := range []string{"curl/8.5.0", "private-cookie-value", "private-token"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("raw header or cookie leaked into Event: %s", raw)
		}
	}
}

func TestBotEnforcementModesThrottleChallengeBlockAndBans(t *testing.T) {
	// 1. Throttle mode: allows up to botThrottlePerMinute, then returns 429 with RateLimit-* and Retry-After.
	throttleEngine := &Engine{
		layers: map[string]string{"*": `{"botMode":"throttle","botThrottlePerMinute":1}`},
		cache:  map[string]*policy{},
	}
	w1 := httptest.NewRecorder()
	if !allowedRequest(throttleEngine, w1, scraperRequest("GET", "/page", "192.0.2.60"), "lab", "site", "page") || w1.Code != 200 {
		t.Fatalf("first throttled request should pass, got %d", w1.Code)
	}
	w2 := httptest.NewRecorder()
	if allowedRequest(throttleEngine, w2, scraperRequest("GET", "/page", "192.0.2.60"), "lab", "site", "page") || w2.Code != 429 {
		t.Fatalf("second throttled request should return 429, got %d", w2.Code)
	}
	if w2.Header().Get("RateLimit-Limit") != "1" || w2.Header().Get("Retry-After") == "" {
		t.Fatalf("missing rate limit headers: %v", w2.Header())
	}

	// 2. Challenge mode: HTML route gets interstitial -> PoW solve -> signed clearance cookie -> passes;
	// non-HTML API route bypasses HTML interstitial.
	challengeEngine := &Engine{
		layers: map[string]string{"*": `{"botMode":"challenge","botThrottlePerMinute":5}`},
		cache:  map[string]*policy{},
	}
	// Non-HTML API request bypasses challenge HTML interstitial.
	apiReq := scraperRequest("GET", "/api/items", "192.0.2.61")
	apiReq.Header.Set("Accept", "application/json")
	apiRec := httptest.NewRecorder()
	if !allowedRequest(challengeEngine, apiRec, apiReq, "lab", "site", "api/items") || apiRec.Code != 200 {
		t.Fatalf("non-HTML API request should bypass challenge interstitial, got %d", apiRec.Code)
	}

	// HTML route receives local JS challenge page.
	htmlRec := httptest.NewRecorder()
	if allowedRequest(challengeEngine, htmlRec, scraperRequest("GET", "/docs", "192.0.2.62"), "lab", "site", "docs") {
		t.Fatal("HTML scraper should be challenged")
	}
	if htmlRec.Code != 429 || htmlRec.Header().Get("X-Bot-Challenge") != "1" || !strings.Contains(htmlRec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("unexpected challenge response: code=%d headers=%v", htmlRec.Code, htmlRec.Header())
	}
	tokenRe := regexp.MustCompile(`var token = "([^"]+)"`)
	m := tokenRe.FindStringSubmatch(htmlRec.Body.String())
	if len(m) != 2 {
		t.Fatalf("challenge token not found in interstitial HTML")
	}
	token := m[1]
	// Solve PoW locally.
	solution := ""
	for n := range 1_000_000 {
		cand := strconv.Itoa(n)
		if botHasLeadingZeroBits(sha256.Sum256([]byte(token+":"+cand)), botChallengeDifficulty) {
			solution = cand
			break
		}
	}
	if solution == "" {
		t.Fatal("failed to solve local PoW challenge")
	}
	// Submit PoW solution to obtain signed clearance cookie.
	verifyReq := scraperRequest("GET", "/docs", "192.0.2.62")
	verifyReq.Header.Set(botChallengeHeaderTok, token)
	verifyReq.Header.Set(botChallengeHeaderSol, solution)
	verifyRec := httptest.NewRecorder()
	if allowedRequest(challengeEngine, verifyRec, verifyReq, "lab", "site", "docs") {
		t.Fatal("challenge verification should terminate locally with 204")
	}
	if verifyRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for valid PoW solution, got %d", verifyRec.Code)
	}
	cookies := verifyRec.Result().Cookies()
	var clearance *http.Cookie
	for _, c := range cookies {
		if c.Name == botClearanceCookie {
			clearance = c
			break
		}
	}
	if clearance == nil || !clearance.HttpOnly {
		t.Fatalf("expected HttpOnly clearance cookie, got %v", cookies)
	}
	// Replay with clearance cookie: now allowed!
	clearedReq := scraperRequest("GET", "/docs", "192.0.2.62")
	clearedReq.AddCookie(clearance)
	clearedRec := httptest.NewRecorder()
	if !allowedRequest(challengeEngine, clearedRec, clearedReq, "lab", "site", "docs") || clearedRec.Code != 200 {
		t.Fatalf("request with valid clearance cookie should pass, got %d", clearedRec.Code)
	}

	// 3. Block mode with opt-in botBanAfter > 0 triggers app-scoped temporary ban isolating adjacent apps.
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
	if err = db.SavePolicy("owner", "lab", `{"botMode":"block","botBanAfter":2,"banMinutes":2}`); err != nil {
		t.Fatal(err)
	}
	blockEngine, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	// Strike 1 and strike 2 on app "one" trigger a temporary ban.
	for i := range 2 {
		w := httptest.NewRecorder()
		if allowedRequest(blockEngine, w, scraperRequest("GET", "/", "192.0.2.70"), "lab", "one", "") || w.Code != 403 {
			t.Fatalf("strike %d expected 403, got %d", i+1, w.Code)
		}
	}
	// Now even a normal browser from 192.0.2.70 is banned on "one", but "two" remains isolated and allowed!
	b1 := browserRequest("GET", "/")
	b1.RemoteAddr = "192.0.2.70:4321"
	wBan := httptest.NewRecorder()
	if allowedRequest(blockEngine, wBan, b1, "lab", "one", "") || wBan.Code != 403 {
		t.Fatalf("expected banned IP to be blocked on lab/one, got %d", wBan.Code)
	}
	b2 := browserRequest("GET", "/")
	b2.RemoteAddr = "192.0.2.70:4321"
	wOther := httptest.NewRecorder()
	if !allowedRequest(blockEngine, wOther, b2, "lab", "two", "") || wOther.Code != 200 {
		t.Fatalf("expected adjacent app lab/two to remain isolated, got %d", wOther.Code)
	}
}

func TestBotExclusionsAndAlwaysAllow(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*": `{"botMode":"block","botExclude":["/healthz","/api/"],"alwaysAllow":["192.0.2.99"],"methods":["GET"]}`,
		},
		cache: map[string]*policy{},
	}
	// Excluded exact and prefix paths skip bot enforcement.
	for _, p := range []string{"healthz", "api/v1/status"} {
		w := httptest.NewRecorder()
		if !allowedRequest(e, w, scraperRequest("GET", "/"+p, "192.0.2.80"), "lab", "site", p) || w.Code != 200 {
			t.Fatalf("expected botExclude path /%s to pass, got %d", p, w.Code)
		}
	}
	// Other independent restrictions (e.g. method restriction) still apply on botExclude paths.
	wMethod := httptest.NewRecorder()
	if allowedRequest(e, wMethod, scraperRequest("POST", "/api/v1/status", "192.0.2.80"), "lab", "site", "api/v1/status") || wMethod.Code != 405 {
		t.Fatalf("expected method restriction to still reject POST on botExclude path, got %d", wMethod.Code)
	}
	// Non-excluded path is blocked.
	wBlock := httptest.NewRecorder()
	if allowedRequest(e, wBlock, scraperRequest("GET", "/private", "192.0.2.80"), "lab", "site", "private") || wBlock.Code != 403 {
		t.Fatalf("expected non-excluded path to be blocked, got %d", wBlock.Code)
	}
	// alwaysAllow bypasses bot enforcement.
	wAllow := httptest.NewRecorder()
	if !allowedRequest(e, wAllow, scraperRequest("GET", "/private", "192.0.2.99"), "lab", "site", "private") || wAllow.Code != 200 {
		t.Fatalf("expected alwaysAllow IP to bypass bot stage, got %d", wAllow.Code)
	}
}

type mockBotResolver struct {
	calls atomic.Int32
	ptrs  map[string][]string
	ips   map[string][]net.IPAddr
}

func (m *mockBotResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	m.calls.Add(1)
	if names, ok := m.ptrs[addr]; ok {
		return names, nil
	}
	return nil, errors.New("not found")
}

func (m *mockBotResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := m.ips[host]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func TestVerifiedBotFeedsFallbackAndOptInRDNS(t *testing.T) {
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
	if err = db.SavePolicy("owner", "*", `{"botMode":"block","verifiedBots":["googlebot","uptimerobot"]}`); err != nil {
		t.Fatal(err)
	}

	var failFeed atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFeed.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/googlebot.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}`))
		case "/uptimerobot.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("# comment\n203.0.113.10\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	sources := []BotSource{
		{Class: "googlebot", URL: srv.URL + "/googlebot.json"},
		{Class: "uptimerobot", URL: srv.URL + "/uptimerobot.txt"},
	}
	if err = e.ConfigureBotSources(sources, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if err = e.RefreshBots(context.Background(), "owner"); err != nil {
		t.Fatalf("RefreshBots failed: %v", err)
	}
	st := e.BotFeedStatus()
	if st.Failed || st.Networks != 2 || st.UpdatedAt == 0 {
		t.Fatalf("unexpected feed status: %+v", st)
	}

	// Crawler IP in Googlebot CIDR passes even in block mode with scraper-like headers.
	crawlerReq := scraperRequest("GET", "/index.html", "198.51.100.42")
	crawlerReq.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	wCrawler := httptest.NewRecorder()
	if !allowedRequest(e, wCrawler, crawlerReq, "lab", "site", "index.html") || wCrawler.Code != 200 {
		t.Fatalf("verified googlebot CIDR should pass, got %d", wCrawler.Code)
	}

	// UptimeRobot single-IP feed entry also passes.
	uptimeReq := scraperRequest("GET", "/status", "203.0.113.10")
	uptimeReq.Header.Set("User-Agent", "UptimeRobot/2.0")
	wUptime := httptest.NewRecorder()
	if !allowedRequest(e, wUptime, uptimeReq, "lab", "site", "status") || wUptime.Code != 200 {
		t.Fatalf("verified uptimerobot IP should pass, got %d", wUptime.Code)
	}

	// Preview with sample User-Agent and verified crawler IP reports verified bot match.
	preview, err := e.Edit("owner", Input{
		Action:      "inspect",
		Environment: "lab",
		App:         "site",
		Sample:      &Sample{Address: "198.51.100.42", Method: "GET", Path: "/", UserAgent: "Googlebot/2.1"},
	})
	if err != nil || preview.Decision != "allowed" || !strings.Contains(preview.BotMatch, "googlebot") {
		t.Fatalf("unexpected verified-bot preview: %+v err=%v", preview, err)
	}

	// Preview with scraper User-Agent reports bot block and signal match.
	scraperPreview, err := e.Edit("owner", Input{
		Action:      "inspect",
		Environment: "lab",
		App:         "site",
		Sample:      &Sample{Address: "192.0.2.88", Method: "GET", Path: "/", UserAgent: "curl/8.5.0"},
	})
	if err != nil || scraperPreview.Decision != "bot block" || !strings.Contains(scraperPreview.BotMatch, "bot-automation-ua") {
		t.Fatalf("unexpected scraper preview: %+v err=%v", scraperPreview, err)
	}

	// Outage retains previous cached CIDR table and surfaces failure diagnostic.
	failFeed.Store(true)
	if err = e.RefreshBots(context.Background(), "owner"); err == nil {
		t.Fatal("expected error when feeds fail")
	}
	stFail := e.BotFeedStatus()
	if !stFail.Failed || stFail.Networks != 2 || stFail.Error == "" {
		t.Fatalf("expected retained cache + diagnostic on outage, got %+v", stFail)
	}
	wStillAllowed := httptest.NewRecorder()
	if !allowedRequest(e, wStillAllowed, crawlerReq, "lab", "site", "index.html") || wStillAllowed.Code != 200 {
		t.Fatalf("verified crawler must remain allowed during feed outage, got %d", wStillAllowed.Code)
	}

	// Opt-in cached FCrDNS: zero lookups when disabled, passes when enabled and forward-confirmed.
	resolver := &mockBotResolver{
		ptrs: map[string][]string{
			"192.0.2.200": {"crawl-192-0-2-200.googlebot.com."},
			"192.0.2.201": {"crawl-spoof.googlebot.com."},
		},
		ips: map[string][]net.IPAddr{
			"crawl-192-0-2-200.googlebot.com": {{IP: net.ParseIP("192.0.2.200")}},
			"crawl-spoof.googlebot.com":       {{IP: net.ParseIP("198.51.100.1")}},
		},
	}
	e.botRDNS.resolver = resolver

	// Disabled by default: zero DNS calls.
	rdnsReq := scraperRequest("GET", "/", "192.0.2.200")
	rdnsReq.Header.Set("User-Agent", "curl/8.5.0 Googlebot/2.1")
	wNoRDNS := httptest.NewRecorder()
	if allowedRequest(e, wNoRDNS, rdnsReq, "lab", "site", "") || resolver.calls.Load() != 0 {
		t.Fatalf("FCrDNS must not run when disabled; calls=%d code=%d", resolver.calls.Load(), wNoRDNS.Code)
	}

	// Enable botReverseDns explicitly.
	if err = db.SavePolicy("owner", "*", `{"botMode":"block","verifiedBots":["googlebot"],"botReverseDns":true}`); err != nil {
		t.Fatal(err)
	}
	if err = e.Reload(); err != nil {
		t.Fatal(err)
	}
	wRDNS := httptest.NewRecorder()
	if !allowedRequest(e, wRDNS, rdnsReq, "lab", "site", "") || wRDNS.Code != 200 {
		t.Fatalf("forward-confirmed Googlebot should pass when botReverseDns enabled, got %d", wRDNS.Code)
	}
	// Second request hits cache without another LookupAddr call.
	wRDNSCached := httptest.NewRecorder()
	if !allowedRequest(e, wRDNSCached, rdnsReq, "lab", "site", "") || resolver.calls.Load() != 1 {
		t.Fatalf("expected cached FCrDNS result, calls=%d", resolver.calls.Load())
	}
	// Spoofed PTR whose forward IP does not match must still be blocked.
	spoofReq := scraperRequest("GET", "/", "192.0.2.201")
	spoofReq.Header.Set("User-Agent", "curl/8.5.0 Googlebot/2.1")
	wSpoof := httptest.NewRecorder()
	if allowedRequest(e, wSpoof, spoofReq, "lab", "site", "") || wSpoof.Code != 403 {
		t.Fatalf("spoofed PTR without matching forward IP must be blocked, got %d", wSpoof.Code)
	}
}

func TestBotSplitAPIBrowserScoringAndNonMozillaHTML(t *testing.T) {
	// Standard HTTP/mobile API libraries calling JSON API routes score below default threshold 50.
	for _, ua := range []string{
		"okhttp/4.12.0",
		"Go-http-client/2.0",
		"axios/1.7.2",
		"python-requests/2.32.3",
	} {
		req := httptest.NewRequest("GET", "/api/v1/items", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "application/json")
		matches, score := scoreBot(req, "")
		if score >= 50 {
			t.Fatalf("expected standard HTTP library %q JSON API call to score < 50, got %d (%v)", ua, score, matches)
		}
	}

	// Offensive scanners always score >= 60 even on JSON API routes.
	for _, ua := range []string{
		"sqlmap/1.8.4#stable",
		"Mozilla/5.00 (Nikto/2.5.0)",
		"Nuclei - Open-source project",
	} {
		req := httptest.NewRequest("GET", "/api/v1/items", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "application/json")
		matches, score := scoreBot(req, "")
		if score < 60 || !slices.ContainsFunc(matches, func(m Match) bool { return m.ID == "bot-scanner-ua" }) {
			t.Fatalf("expected offensive scanner %q to score >= 60 with bot-scanner-ua, got %d (%v)", ua, score, matches)
		}
	}

	// Custom non-Mozilla User-Agent requesting HTML without browser headers scores >= 50.
	nonMozillaHTML := httptest.NewRequest("GET", "/articles", nil)
	nonMozillaHTML.Header.Set("User-Agent", "CustomScraper/1.0")
	nonMozillaHTML.Header.Set("Accept", "text/html")
	matches, score := scoreBot(nonMozillaHTML, "")
	if score < 50 || !slices.ContainsFunc(matches, func(m Match) bool { return m.ID == "bot-non-browser-html" }) {
		t.Fatalf("expected custom non-Mozilla HTML scraper to score >= 50, got %d (%v)", score, matches)
	}

	// Even when Accept-Encoding is sent, missing Accept-Language and Sec-Fetch-* on HTML reaches >= 50.
	nonMozillaWithEnc := httptest.NewRequest("GET", "/articles", nil)
	nonMozillaWithEnc.Header.Set("User-Agent", "CustomScraper/1.0")
	nonMozillaWithEnc.Header.Set("Accept", "text/html")
	nonMozillaWithEnc.Header.Set("Accept-Encoding", "gzip")
	if _, score := scoreBot(nonMozillaWithEnc, ""); score < 50 {
		t.Fatalf("expected custom non-Mozilla HTML scraper with Accept-Encoding to score >= 50, got %d", score)
	}

	// Custom non-Mozilla API client requesting JSON remains below 50.
	nonMozillaAPI := httptest.NewRequest("GET", "/api/v1/status", nil)
	nonMozillaAPI.Header.Set("User-Agent", "PartnerWebhook/2.0")
	nonMozillaAPI.Header.Set("Accept", "application/json")
	if _, score := scoreBot(nonMozillaAPI, ""); score >= 50 {
		t.Fatalf("expected custom non-Mozilla JSON API client to score < 50, got %d", score)
	}
}

func TestBotExceptionsMatching(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*": `{
				"botMode": "block",
				"botExclude": ["/legacy-health"],
				"botExceptions": [
					{
						"id": "partner-webhook",
						"paths": ["prefix:/webhooks/"],
						"methods": ["POST"],
						"headers": ["X-Webhook-Signature"],
						"sources": ["198.51.100.0/24"]
					}
				]
			}`,
		},
		cache: map[string]*policy{},
	}

	// Matching path, method, header presence, and source CIDR bypasses bot block even with scanner UA.
	okReq := httptest.NewRequest("POST", "/webhooks/orders", nil)
	okReq.RemoteAddr = "198.51.100.25:4321"
	okReq.Header.Set("User-Agent", "sqlmap/1.8")
	okReq.Header.Set("X-Webhook-Signature", "sig-123")
	wOK := httptest.NewRecorder()
	if !allowedRequest(e, wOK, okReq, "lab", "site", "webhooks/orders") || wOK.Code != 200 {
		t.Fatalf("expected matching botException to allow request, got %d", wOK.Code)
	}

	// Missing required header is blocked.
	noHdr := httptest.NewRequest("POST", "/webhooks/orders", nil)
	noHdr.RemoteAddr = "198.51.100.25:4321"
	noHdr.Header.Set("User-Agent", "sqlmap/1.8")
	wNoHdr := httptest.NewRecorder()
	if allowedRequest(e, wNoHdr, noHdr, "lab", "site", "webhooks/orders") || wNoHdr.Code != 403 {
		t.Fatalf("expected missing header to fail botException match, got %d", wNoHdr.Code)
	}

	// Non-matching method is blocked.
	badMethod := httptest.NewRequest("GET", "/webhooks/orders", nil)
	badMethod.RemoteAddr = "198.51.100.25:4321"
	badMethod.Header.Set("User-Agent", "sqlmap/1.8")
	badMethod.Header.Set("X-Webhook-Signature", "sig-123")
	wBadMethod := httptest.NewRecorder()
	if allowedRequest(e, wBadMethod, badMethod, "lab", "site", "webhooks/orders") || wBadMethod.Code != 403 {
		t.Fatalf("expected wrong method to fail botException match, got %d", wBadMethod.Code)
	}

	// Non-matching source CIDR is blocked.
	badSrc := httptest.NewRequest("POST", "/webhooks/orders", nil)
	badSrc.RemoteAddr = "203.0.113.5:4321"
	badSrc.Header.Set("User-Agent", "sqlmap/1.8")
	badSrc.Header.Set("X-Webhook-Signature", "sig-123")
	wBadSrc := httptest.NewRecorder()
	if allowedRequest(e, wBadSrc, badSrc, "lab", "site", "webhooks/orders") || wBadSrc.Code != 403 {
		t.Fatalf("expected non-matching source CIDR to fail botException match, got %d", wBadSrc.Code)
	}

	// Legacy BotExclude remains backward compatible.
	legacyReq := scraperRequest("GET", "/legacy-health", "203.0.113.5")
	wLegacy := httptest.NewRecorder()
	if !allowedRequest(e, wLegacy, legacyReq, "lab", "site", "legacy-health") || wLegacy.Code != 200 {
		t.Fatalf("expected legacy botExclude to remain allowed, got %d", wLegacy.Code)
	}
}

func TestRefreshBotsPartialFailureMergeAndRetryDue(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var failGoogle atomic.Bool
	var uptimeIP atomic.Value
	uptimeIP.Store("203.0.113.10")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/googlebot.json":
			if failGoogle.Load() {
				http.Error(w, "upstream timeout", http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"198.51.100.0/24"}]}`))
		case "/uptimerobot.txt":
			_, _ = w.Write([]byte(uptimeIP.Load().(string) + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	sources := []BotSource{
		{Class: "googlebot", URL: srv.URL + "/googlebot.json"},
		{Class: "uptimerobot", URL: srv.URL + "/uptimerobot.txt"},
	}
	if err = e.ConfigureBotSources(sources, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	// Initial full refresh succeeds.
	if err = e.RefreshBots(context.Background(), "owner"); err != nil {
		t.Fatalf("initial RefreshBots failed: %v", err)
	}
	if e.botDataDue(time.Now()) {
		t.Fatal("expected botDataDue to be false right after clean refresh")
	}

	// Simulate partial failure: googlebot fails while uptimerobot succeeds with a new IP.
	failGoogle.Store(true)
	uptimeIP.Store("203.0.113.20")
	if err = e.RefreshBots(context.Background(), "owner"); err == nil {
		t.Fatal("expected partial failure error from RefreshBots")
	}

	st := e.BotFeedStatus()
	if !st.Failed || st.Networks != 2 || st.FailedClasses["googlebot"] == "" {
		t.Fatalf("unexpected partial failure status: %+v", st)
	}
	if _, failedUptime := st.FailedClasses["uptimerobot"]; failedUptime {
		t.Fatalf("uptimerobot should not be marked failed: %+v", st.FailedClasses)
	}

	// Failed class must remain persisted in verified-bots.csv alongside the newly updated class.
	rawCSV, err := os.ReadFile(filepath.Join(db.DataDir(), "verified-bots.csv"))
	if err != nil {
		t.Fatal(err)
	}
	csvText := string(rawCSV)
	if !strings.Contains(csvText, "198.51.100.0/24,googlebot") {
		t.Fatalf("failed class googlebot was dropped from verified-bots.csv:\n%s", csvText)
	}
	if !strings.Contains(csvText, "203.0.113.20/32,uptimerobot") {
		t.Fatalf("updated class uptimerobot missing from verified-bots.csv:\n%s", csvText)
	}

	// botDataDue must return true even immediately after writing verified-bots.csv so the 15-minute retry runs.
	if !e.botDataDue(time.Now().Add(botRetryInterval)) {
		t.Fatal("expected botDataDue to return true when table.failed is true")
	}

	// Once googlebot recovers, FailedClasses clears and botDataDue returns false.
	failGoogle.Store(false)
	if err = e.RefreshBots(context.Background(), "owner"); err != nil {
		t.Fatalf("recovery RefreshBots failed: %v", err)
	}
	stOK := e.BotFeedStatus()
	if stOK.Failed || len(stOK.FailedClasses) != 0 || stOK.Networks != 2 {
		t.Fatalf("expected clean recovery status, got %+v", stOK)
	}
	if e.botDataDue(time.Now()) {
		t.Fatal("expected botDataDue to be false after recovery")
	}
}

func TestDownloadBotFeedRedirects(t *testing.T) {
	var srvURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hop1":
			http.Redirect(w, r, srvURL+"/hop2", http.StatusFound)
		case "/hop2":
			http.Redirect(w, r, srvURL+"/hop3", http.StatusFound)
		case "/hop3":
			http.Redirect(w, r, srvURL+"/final.txt", http.StatusFound)
		case "/hop0":
			http.Redirect(w, r, srvURL+"/hop1", http.StatusFound) // 4 hops total -> must reject
		case "/downgrade":
			http.Redirect(w, r, "http://127.0.0.1/final.txt", http.StatusFound)
		case "/query-redirect":
			http.Redirect(w, r, srvURL+"/final.txt?token=1", http.StatusFound)
		case "/final.txt":
			_, _ = w.Write([]byte("198.51.100.1\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	client := newBotFeedClient(srv.Client().Transport)

	// Up to 3 valid HTTPS redirects succeed.
	entries := map[netip.Prefix][]string{}
	if err := downloadBotFeed(context.Background(), client, BotSource{Class: "googlebot", URL: srvURL + "/hop1"}, entries); err != nil {
		t.Fatalf("expected 3 valid HTTPS redirects to succeed, got %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 prefix after redirect, got %d", len(entries))
	}

	// More than 3 hops is rejected.
	entries = map[netip.Prefix][]string{}
	if err := downloadBotFeed(context.Background(), client, BotSource{Class: "googlebot", URL: srvURL + "/hop0"}, entries); !errors.Is(err, errBotDownload) {
		t.Fatalf("expected >3 redirects to fail with errBotDownload, got %v", err)
	}

	// Downgrade to HTTP is rejected with ErrBotSource.
	entries = map[netip.Prefix][]string{}
	if err := downloadBotFeed(context.Background(), client, BotSource{Class: "googlebot", URL: srvURL + "/downgrade"}, entries); !errors.Is(err, ErrBotSource) {
		t.Fatalf("expected HTTP downgrade redirect to fail with ErrBotSource, got %v", err)
	}

	// Redirect target with query string is rejected with ErrBotSource.
	entries = map[netip.Prefix][]string{}
	if err := downloadBotFeed(context.Background(), client, BotSource{Class: "googlebot", URL: srvURL + "/query-redirect"}, entries); !errors.Is(err, ErrBotSource) {
		t.Fatalf("expected query-string redirect to fail with ErrBotSource, got %v", err)
	}
}

type controlledBotResolver struct {
	addrCalls atomic.Int32
	ipCalls   atomic.Int32
	onLookup  func(ctx context.Context, addr string)
	ptrs      map[string][]string
	ips       map[string][]net.IPAddr
}

func (m *controlledBotResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	m.addrCalls.Add(1)
	if m.onLookup != nil {
		m.onLookup(ctx, addr)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if names, ok := m.ptrs[addr]; ok {
		return names, nil
	}
	return nil, errors.New("not found")
}

func (m *controlledBotResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	m.ipCalls.Add(1)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if ips, ok := m.ips[host]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func newRDNSTestEngine(t *testing.T, policyJSON string) *Engine {
	t.Helper()
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "*", policyJSON); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestVerifyBotRDNSConcurrentCoalescing(t *testing.T) {
	e := newRDNSTestEngine(t, `{"botMode":"block","verifiedBots":["duckduckbot"],"botReverseDns":true}`)

	const concurrency = 32
	resolver := &controlledBotResolver{
		ptrs: map[string][]string{
			"192.0.2.200": {"bot.duckduckgo.com."},
		},
		ips: map[string][]net.IPAddr{
			"bot.duckduckgo.com": {{IP: net.ParseIP("192.0.2.200")}},
		},
		onLookup: func(_ context.Context, _ string) {
			time.Sleep(40 * time.Millisecond)
		},
	}
	e.botRDNS.resolver = resolver

	start := make(chan struct{})
	var wg sync.WaitGroup
	var allowed atomic.Int32
	wg.Add(concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			<-start
			req := scraperRequest("GET", "/", "192.0.2.200")
			req.Header.Set("User-Agent", "curl/8.5.0 DuckDuckBot/1.1")
			w := httptest.NewRecorder()
			if allowedRequest(e, w, req, "lab", "site", "") && w.Code == http.StatusOK {
				allowed.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := allowed.Load(); got != concurrency {
		t.Fatalf("expected all %d concurrent requests to succeed, got %d", concurrency, got)
	}
	if calls := resolver.addrCalls.Load(); calls != 1 {
		t.Fatalf("expected exactly 1 LookupAddr call for coalesced burst, got %d", calls)
	}

	// Verify cancelling one waiter does not abort the shared detached lookup for other waiters.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	cancelResolver := &controlledBotResolver{
		ptrs: map[string][]string{
			"192.0.2.202": {"bot2.duckduckgo.com."},
		},
		ips: map[string][]net.IPAddr{
			"bot2.duckduckgo.com": {{IP: net.ParseIP("192.0.2.202")}},
		},
		onLookup: func(ctx context.Context, _ string) {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-ctx.Done():
			}
		},
	}
	e.botRDNS.resolver = cancelResolver

	ip2 := netip.MustParseAddr("192.0.2.202")
	ctx1, cancel1 := context.WithCancel(context.Background())
	res1 := make(chan string, 1)
	res2 := make(chan string, 1)
	go func() {
		res1 <- e.verifyBotRDNS(ctx1, []string{"duckduckbot"}, ip2, "DuckDuckBot/1.1")
	}()
	<-started
	go func() {
		res2 <- e.verifyBotRDNS(context.Background(), []string{"duckduckbot"}, ip2, "DuckDuckBot/1.1")
	}()
	// Give the second waiter a moment to attach to the in-flight singleflight call.
	time.Sleep(15 * time.Millisecond)
	cancel1()

	select {
	case got1 := <-res1:
		if got1 != "" {
			t.Fatalf("expected cancelled waiter to return unverified, got %q", got1)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("cancelled waiter did not stop early")
	}

	close(release)
	select {
	case got2 := <-res2:
		if got2 != "duckduckbot" {
			t.Fatalf("expected remaining waiter to receive verified result, got %q", got2)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("remaining waiter did not receive result after release")
	}
	if calls := cancelResolver.addrCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 LookupAddr call across waiters, got %d", calls)
	}
}

func TestVerifyBotRDNSConcurrencyCap(t *testing.T) {
	// Configure an InFlight cap larger than maxBotRDNSConcurrent so the 32 slow lookups
	// saturate the FCrDNS semaphore while leaving room to verify excess IPs do not stall
	// or exhaust app InFlight capacity.
	e := newRDNSTestEngine(t, `{"botMode":"block","verifiedBots":["duckduckbot"],"botReverseDns":true,"inFlight":36}`)

	started := make(chan struct{}, maxBotRDNSConcurrent+8)
	release := make(chan struct{})
	ptrs := map[string][]string{
		"198.51.100.200": {"retry.duckduckgo.com."},
	}
	ips := map[string][]net.IPAddr{
		"retry.duckduckgo.com": {{IP: net.ParseIP("198.51.100.200")}},
	}
	resolver := &controlledBotResolver{
		ptrs: ptrs,
		ips:  ips,
		onLookup: func(ctx context.Context, addr string) {
			if addr == "198.51.100.200" {
				return
			}
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
		},
	}
	e.botRDNS.resolver = resolver

	// Saturate all 32 global FCrDNS semaphore slots with distinct slow IPs.
	var wg sync.WaitGroup
	wg.Add(maxBotRDNSConcurrent)
	for i := range maxBotRDNSConcurrent {
		ip := "198.51.100." + strconv.Itoa(i+1)
		go func() {
			defer wg.Done()
			req := scraperRequest("GET", "/", ip)
			req.Header.Set("User-Agent", "curl/8.5.0 DuckDuckBot/1.1")
			w := httptest.NewRecorder()
			_ = allowedRequest(e, w, req, "lab", "site", "")
		}()
	}
	for range maxBotRDNSConcurrent {
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("timed out waiting for FCrDNS semaphore saturation")
		}
	}

	// Send 10 additional distinct uncached IPs while the semaphore is saturated.
	// They must fail fast (unverified -> HTTP 403) without blocking or triggering HTTP 503.
	start := time.Now()
	for i := range 10 {
		ip := "198.51.100." + strconv.Itoa(200+i)
		req := scraperRequest("GET", "/", ip)
		req.Header.Set("User-Agent", "curl/8.5.0 DuckDuckBot/1.1")
		w := httptest.NewRecorder()
		if allowedRequest(e, w, req, "lab", "site", "") || w.Code != http.StatusForbidden {
			close(release)
			t.Fatalf("expected fast-fail 403 for excess IP %s, got code=%d", ip, w.Code)
		}
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		close(release)
		t.Fatalf("excess uncached IPs should fail fast without blocking, took %v", elapsed)
	}
	if calls := resolver.addrCalls.Load(); calls != maxBotRDNSConcurrent {
		close(release)
		t.Fatalf("expected exactly %d LookupAddr calls under saturation, got %d", maxBotRDNSConcurrent, calls)
	}

	// Legitimate traffic still fits in the remaining InFlight slots because excess IPs did not pile up.
	wBrowser := httptest.NewRecorder()
	if !allowedRequest(e, wBrowser, browserRequest("GET", "/"), "lab", "site", "") || wBrowser.Code != http.StatusOK {
		close(release)
		t.Fatalf("expected browser request to succeed while FCrDNS semaphore is saturated, got %d", wBrowser.Code)
	}

	close(release)
	wg.Wait()

	// A fast-failed IP must not have been negatively cached, so it verifies once capacity frees up.
	retryReq := scraperRequest("GET", "/", "198.51.100.200")
	retryReq.Header.Set("User-Agent", "curl/8.5.0 DuckDuckBot/1.1")
	wRetry := httptest.NewRecorder()
	if !allowedRequest(e, wRetry, retryReq, "lab", "site", "") || wRetry.Code != http.StatusOK {
		t.Fatalf("expected previously fast-failed crawler IP to verify after semaphore drains, got %d", wRetry.Code)
	}
}

func TestVerifyBotRDNSCacheIsolation(t *testing.T) {
	posIP := netip.MustParseAddr("192.0.2.200")
	var posCalls atomic.Int32
	resolver := &controlledBotResolver{
		ptrs: map[string][]string{
			"192.0.2.200": {"bot.duckduckgo.com."},
		},
		ips: map[string][]net.IPAddr{
			"bot.duckduckgo.com": {{IP: net.ParseIP("192.0.2.200")}},
		},
		onLookup: func(_ context.Context, addr string) {
			if addr == "192.0.2.200" {
				posCalls.Add(1)
			}
		},
	}
	e := &Engine{}
	e.botRDNS.resolver = resolver
	allowed := []string{"duckduckbot"}
	ua := "DuckDuckBot/1.1"

	if got := e.verifyBotRDNS(context.Background(), allowed, posIP, ua); got != "duckduckbot" {
		t.Fatalf("expected initial positive verification, got %q", got)
	}
	if calls := posCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 initial LookupAddr for positive IP, got %d", calls)
	}

	// Flood more than 4,096 distinct negative IPs into the cache.
	for i := range maxBotRDNSCache + 500 {
		negIP := netip.AddrFrom4([4]byte{198, byte(18 + (i>>16)&0x7f), byte((i >> 8) & 0xff), byte(i & 0xff)})
		if got := e.verifyBotRDNS(context.Background(), allowed, negIP, ua); got != "" {
			t.Fatalf("expected negative result for %s, got %q", negIP, got)
		}
	}

	// Positive crawler IP must remain cached with zero extra LookupAddr calls.
	if got := e.verifyBotRDNS(context.Background(), allowed, posIP, ua); got != "duckduckbot" {
		t.Fatalf("expected positive IP to remain verified after negative flood, got %q", got)
	}
	if calls := posCalls.Load(); calls != 1 {
		t.Fatalf("expected zero extra LookupAddr calls for cached positive IP, got total %d", calls)
	}

	e.botRDNS.mu.Lock()
	negLen := len(e.botRDNS.negative.items)
	posLen := len(e.botRDNS.positive.items)
	e.botRDNS.mu.Unlock()
	if negLen != maxBotRDNSNegativeCache {
		t.Fatalf("expected negative LRU segment to stay bounded at %d, got %d", maxBotRDNSNegativeCache, negLen)
	}
	if posLen != 1 {
		t.Fatalf("expected positive LRU segment to retain 1 entry, got %d", posLen)
	}
}

func TestVerifyBotRDNSPTRCheckCap(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.210")
	resolver := &controlledBotResolver{
		ptrs: map[string][]string{
			"192.0.2.210": {
				"unrelated-1.example.test.",
				"unrelated-2.example.test.",
				"m1.duckduckgo.com.",
				"m2.duckduckgo.com.",
				"m3.duckduckgo.com.",
				"m4.duckduckgo.com.",
				"m5.duckduckgo.com.", // 5th matching PTR should not be forward-checked
				"m6.duckduckgo.com.",
			},
		},
		ips: map[string][]net.IPAddr{
			"m1.duckduckgo.com": {{IP: net.ParseIP("198.51.100.1")}},
			"m2.duckduckgo.com": {{IP: net.ParseIP("198.51.100.2")}},
			"m3.duckduckgo.com": {{IP: net.ParseIP("198.51.100.3")}},
			"m4.duckduckgo.com": {{IP: net.ParseIP("198.51.100.4")}},
			"m5.duckduckgo.com": {{IP: net.ParseIP("192.0.2.210")}},
		},
	}
	e := &Engine{}
	e.botRDNS.resolver = resolver

	if got := e.verifyBotRDNS(context.Background(), []string{"duckduckbot"}, ip, "DuckDuckBot/1.1"); got != "" {
		t.Fatalf("expected lookup to stop at PTR check cap, got %q", got)
	}
	if calls := resolver.ipCalls.Load(); calls != maxBotRDNSPTRChecks {
		t.Fatalf("expected exactly %d LookupIPAddr calls, got %d", maxBotRDNSPTRChecks, calls)
	}
}

type benchBotResolver struct {
	delay     time.Duration
	addrCalls atomic.Int64
	posIP     string
	posCalls  atomic.Int64
	ptrs      map[string][]string
	ips       map[string][]net.IPAddr
}

func (m *benchBotResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	m.addrCalls.Add(1)
	if addr == m.posIP {
		m.posCalls.Add(1)
	}
	if m.delay > 0 {
		select {
		case <-time.After(m.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if names, ok := m.ptrs[addr]; ok {
		return names, nil
	}
	return nil, errors.New("not found")
}

func (m *benchBotResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := m.ips[host]; ok {
		return ips, nil
	}
	return nil, errors.New("not found")
}

func BenchmarkVerifyBotRDNSConcurrent(b *testing.B) {
	const concurrency = 32
	ip := netip.MustParseAddr("192.0.2.200")
	allowed := []string{"googlebot"}
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	resolver := &benchBotResolver{
		delay: 2 * time.Millisecond,
		ptrs:  map[string][]string{"192.0.2.200": {"crawl-192-0-2-200.googlebot.com."}},
		ips:   map[string][]net.IPAddr{"crawl-192-0-2-200.googlebot.com": {{IP: net.ParseIP("192.0.2.200")}}},
	}

	b.ResetTimer()
	for range b.N {
		e := &Engine{}
		e.botRDNS.resolver = resolver
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(concurrency)
		for range concurrency {
			go func() {
				defer wg.Done()
				<-start
				if got := e.verifyBotRDNS(context.Background(), allowed, ip, ua); got != "googlebot" {
					b.Errorf("expected googlebot, got %q", got)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	b.StopTimer()
	b.ReportMetric(float64(resolver.addrCalls.Load())/float64(b.N), "lookups/op")
}

func BenchmarkVerifyBotRDNSCacheOverflow(b *testing.B) {
	posIP := netip.MustParseAddr("192.0.2.200")
	allowed := []string{"googlebot"}
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	resolver := &benchBotResolver{
		posIP: "192.0.2.200",
		ptrs:  map[string][]string{"192.0.2.200": {"crawl-192-0-2-200.googlebot.com."}},
		ips:   map[string][]net.IPAddr{"crawl-192-0-2-200.googlebot.com": {{IP: net.ParseIP("192.0.2.200")}}},
	}
	e := &Engine{}
	e.botRDNS.resolver = resolver

	// Seed the verified positive crawler entry before overflow pressure.
	if got := e.verifyBotRDNS(context.Background(), allowed, posIP, ua); got != "googlebot" {
		b.Fatalf("expected initial positive match, got %q", got)
	}
	resolver.posCalls.Store(0)
	resolver.addrCalls.Store(0)

	b.ResetTimer()
	for i := range b.N {
		// Distinct negative IPs in 198.18.0.0/15 (RFC 2544 benchmark space) and beyond.
		negIP := netip.AddrFrom4([4]byte{198, byte(18 + (i>>16)&0x7f), byte((i >> 8) & 0xff), byte(i & 0xff)})
		_ = e.verifyBotRDNS(context.Background(), allowed, negIP, ua)
		if got := e.verifyBotRDNS(context.Background(), allowed, posIP, ua); got != "googlebot" {
			b.Fatalf("expected positive entry to verify, got %q", got)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(resolver.posCalls.Load()), "pos_re_lookups")
	b.ReportMetric(float64(resolver.addrCalls.Load())/float64(b.N), "lookups/op")
}
