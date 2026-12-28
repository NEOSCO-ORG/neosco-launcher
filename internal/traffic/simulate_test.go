package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestSimulateWAFQueryHeadersCookiesAndBody(t *testing.T) {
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

	// 1. Below-threshold WAF match in query string still reports matches, score, threshold, and source.
	draft := Patch{
		"waf":       json.RawMessage(`"block"`),
		"threshold": json.RawMessage(`5`),
		"rules":     json.RawMessage(`["custom-probe:2:probe-token"]`),
	}
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings:    draft,
		Sample: &Sample{
			Address:     "192.0.2.10",
			Method:      "POST",
			Path:        "/api/search",
			Query:       "q=probe-token",
			ContentType: "application/json",
			Headers:     map[string]string{"X-Test": "value"},
			Cookies:     map[string]string{"session": "synthetic-cookie"},
			Body:        `{"ok":true}`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed" {
		t.Fatalf("expected allowed below threshold, got %+v", report.Result)
	}
	if report.Result.Score != 2 || report.Result.Threshold != 5 || len(report.Result.Matches) != 1 || report.Result.Matches[0].ID != "custom-probe" || report.Result.Matches[0].Score != 2 {
		t.Fatalf("unexpected below-threshold WAF result: %+v", report.Result)
	}
	var wafStage *StageTrace
	for i := range report.Stages {
		if report.Stages[i].Stage == "waf" {
			wafStage = &report.Stages[i]
			break
		}
	}
	if wafStage == nil || wafStage.Outcome != "detected" || wafStage.Score != 2 || wafStage.Threshold != 5 || wafStage.Source != "lab/site" {
		t.Fatalf("unexpected WAF stage trace: %+v", wafStage)
	}

	// 2. Body match triggers WAF block in draft settings without mutating bans or recording events.
	blockDraft := Patch{
		"waf":       json.RawMessage(`"block"`),
		"threshold": json.RawMessage(`5`),
		"banAfter":  json.RawMessage(`1`),
		"rules":     json.RawMessage(`["body-rule:5:evil-payload"]`),
	}
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings:    blockDraft,
		Sample: &Sample{
			Address:     "192.0.2.10",
			Method:      "POST",
			Path:        "/api/submit",
			ContentType: "application/json",
			Body:        `{"note":"evil-payload"}`,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "WAF block" || report.Result.Stage != "waf" || report.Result.Source != "lab/site" || report.Result.Score != 5 {
		t.Fatalf("expected WAF block, got %+v", report.Result)
	}
	if left, _ := e.checkBan(e.lookup("lab", "site"), "lab", "site", netip.MustParseAddr("192.0.2.10"), time.Now()); left != 0 {
		t.Fatalf("simulation must not issue bans, got %d seconds", left)
	}
	if window := e.Events(state.Identity{Global: true}, ""); len(window.Events) != 0 {
		t.Fatalf("simulation must not emit traffic events, got %d", len(window.Events))
	}

	// 3. Header size limit counts headers and cookies.
	headerDraft := Patch{"headerBytes": json.RawMessage(`256`)}
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings:    headerDraft,
		Sample: &Sample{
			Address: "192.0.2.10",
			Method:  "GET",
			Path:    "/",
			Cookies: map[string]string{"big": strings.Repeat("a", 300)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "header limit" || report.Result.Stage != "fixed" {
		t.Fatalf("expected header limit, got %+v", report.Result)
	}

	// 4. Gzipped body inspection works identically to live admission.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"q":"<script>alert(1)</script>"}`))
	_ = zw.Close()
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings:    Patch{"waf": json.RawMessage(`"block"`)},
		Sample: &Sample{
			Address:     "192.0.2.10",
			Method:      "POST",
			Path:        "/api",
			ContentType: "application/json",
			Headers:     map[string]string{"Content-Encoding": "gzip"},
			Body:        gz.String(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "WAF block" || len(report.Result.Matches) == 0 || report.Result.Matches[0].ID != "script-element" {
		t.Fatalf("expected gzipped body WAF block, got %+v", report.Result)
	}

	// 5. Oversized body (> inspectionLimit) is rejected with ErrSample.
	_, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.10",
			Method:  "POST",
			Path:    "/",
			Body:    strings.Repeat("x", inspectionLimit+1),
		},
	})
	if err != ErrSample {
		t.Fatalf("expected ErrSample for oversized body, got %v", err)
	}
}

func TestSimulateRatePeekReadOnly(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab/site", `{"perMinute":10,"pathLimits":["3 /login"]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Consume 2 live requests on /login/submit.
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/login/submit", nil)
		r.RemoteAddr = "192.0.2.25:4000"
		allowedRequest(e, w, r, "lab", "site", "login/submit")
		if w.Code != 200 {
			t.Fatalf("live request %d failed with %d", i, w.Code)
		}
	}

	// Simulate twice — remaining must stay 1/3 both times and never decrement.
	for i := 0; i < 2; i++ {
		report, err := e.Simulate(SimulationInput{
			Environment: "lab",
			App:         "site",
			Sample: &Sample{
				Address: "192.0.2.25",
				Method:  "POST",
				Path:    "/login/submit",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Result.Decision != "allowed" {
			t.Fatalf("expected allowed on simulate %d, got %+v", i, report.Result)
		}
		if !strings.Contains(report.Result.MatchedLimit, "/login · 3 requests") {
			t.Fatalf("expected matchedLimit for /login, got %q", report.Result.MatchedLimit)
		}
		var rateStage *StageTrace
		for j := range report.Stages {
			if report.Stages[j].Stage == "rate" {
				rateStage = &report.Stages[j]
				break
			}
		}
		if rateStage == nil || rateStage.Outcome != "passed" || rateStage.Limit != 3 || rateStage.Remaining != 1 || rateStage.Source != "lab/site" {
			t.Fatalf("unexpected rate trace on simulate %d: %+v", i, rateStage)
		}
	}

	// The 3rd live request must still succeed because simulations did not charge quota.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login/submit", nil)
	r.RemoteAddr = "192.0.2.25:4001"
	allowedRequest(e, w, r, "lab", "site", "login/submit")
	if w.Code != 200 {
		t.Fatalf("expected 3rd live request to succeed, got %d", w.Code)
	}

	// Now quota is exhausted: simulate must report rate limit blocked with remaining 0.
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.25",
			Method:  "POST",
			Path:    "/login/submit",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "rate limit" || report.Result.Stage != "rate" || report.Result.Source != "lab/site" {
		t.Fatalf("expected rate limit block, got %+v", report.Result)
	}
}

func TestSimulateShadowedWAFAndNoEditLock(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*": `{"paths":["prefix:/blocked"],"waf":"block","threshold":5}`,
		},
		cache: map[string]*policy{},
		bans:  newBans(),
	}

	// Hold e.edit.Lock() to prove Simulate never acquires it.
	e.edit.Lock()
	defer e.edit.Unlock()

	done := make(chan SimulationReport, 1)
	go func() {
		rep, err := e.Simulate(SimulationInput{
			TraceAll: true,
			Sample: &Sample{
				Address:     "192.0.2.50",
				Method:      "POST",
				Path:        "/blocked/item",
				Query:       "x=<script>1</script>",
				ContentType: "text/plain",
				Body:        "union select 1",
			},
		})
		if err != nil {
			t.Errorf("unexpected simulate error: %v", err)
			return
		}
		done <- rep
	}()

	var report SimulationReport
	select {
	case report = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Simulate blocked while e.edit.Lock() was held")
	}

	// Final decision must still be the earlier blocking stage ("path").
	if report.Result.Decision != "path restriction" || report.Result.Stage != "path" || report.Result.Source != "*" {
		t.Fatalf("expected path restriction as primary decision, got %+v", report.Result)
	}
	// With traceAll=true, WAF stage must still have been scored.
	var wafStage *StageTrace
	for i := range report.Stages {
		if report.Stages[i].Stage == "waf" {
			wafStage = &report.Stages[i]
			break
		}
	}
	if wafStage == nil || wafStage.Outcome != "blocked" || wafStage.Score != 10 || len(wafStage.Matches) != 2 {
		t.Fatalf("expected shadowed WAF breakdown in traceAll mode, got %+v", wafStage)
	}
}

func findStageTrace(stages []StageTrace, name string) *StageTrace {
	for i := range stages {
		if stages[i].Stage == name {
			return &stages[i]
		}
	}
	return nil
}

func TestSimulateBotStageAndUserAgent(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab/site", `{"botMode":"throttle","botThreshold":50,"botThrottlePerMinute":1}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	e.bots.current.Store(&botTable{
		networks: map[netip.Prefix][]string{
			netip.MustParsePrefix("198.51.100.0/24"): {"googlebot"},
		},
		widths: []int{24},
	})

	// 1. User-Agent curl/8.5.0 triggers bot block in draft settings without mutating bans or events.
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode":      json.RawMessage(`"block"`),
			"botThreshold": json.RawMessage(`50`),
			"botBanAfter":  json.RawMessage(`1`),
		},
		Sample: &Sample{
			Address:   "192.0.2.30",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "bot block" || report.Result.Stage != "bot" || report.Result.Score < 50 || report.Result.Threshold != 50 {
		t.Fatalf("expected bot block with score >= 50, got %+v", report.Result)
	}
	if report.Result.BotMatch == "" || len(report.Result.Matches) == 0 || report.Result.Matches[0].ID != "bot-automation-ua" {
		t.Fatalf("expected bot-automation-ua signal and botMatch, got %+v", report.Result)
	}
	botTrace := findStageTrace(report.Stages, "bot")
	if botTrace == nil || botTrace.Outcome != "blocked" || botTrace.Reason != "bot block" || botTrace.Score != report.Result.Score {
		t.Fatalf("unexpected bot trace: %+v", botTrace)
	}
	if left, _ := e.checkBan(e.lookup("lab", "site"), "lab", "site", netip.MustParseAddr("192.0.2.30"), time.Now()); left != 0 {
		t.Fatalf("bot simulation must not issue ban, got %ds", left)
	}
	if window := e.Events(state.Identity{Global: true}, ""); len(window.Events) != 0 {
		t.Fatalf("bot simulation must not emit events, got %d", len(window.Events))
	}

	// 2. Custom Headers["User-Agent"] takes precedence over sample.UserAgent.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode":      json.RawMessage(`"block"`),
			"botThreshold": json.RawMessage(`50`),
		},
		Sample: &Sample{
			Address:   "192.0.2.31",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
			Headers: map[string]string{
				"User-Agent":      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
				"Accept":          "text/html",
				"Accept-Language": "en-US,en;q=0.9",
				"Accept-Encoding": "gzip, deflate, br",
				"Sec-Fetch-Mode":  "navigate",
				"Sec-Fetch-Site":  "none",
				"Sec-Ch-Ua":       `"Chromium";v="126"`,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed" {
		t.Fatalf("expected custom User-Agent header to take precedence, got %+v", report.Result)
	}

	// 3. Bot path exclusion and botMode=off skip the bot stage.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode":    json.RawMessage(`"block"`),
			"botExclude": json.RawMessage(`["/health"]`),
		},
		Sample: &Sample{
			Address:   "192.0.2.32",
			Method:    "GET",
			Path:      "/health/live",
			UserAgent: "curl/8.5.0",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed" {
		t.Fatalf("expected excluded path to bypass bot block, got %+v", report.Result)
	}
	if tr := findStageTrace(report.Stages, "bot"); tr == nil || tr.Outcome != "skipped" {
		t.Fatalf("expected bot stage skipped for excluded path, got %+v", tr)
	}

	// 4. Verified bot allowlist bypasses bot scoring.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode":      json.RawMessage(`"block"`),
			"verifiedBots": json.RawMessage(`["googlebot"]`),
		},
		Sample: &Sample{
			Address:   "198.51.100.12",
			Method:    "GET",
			Path:      "/",
			UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed" || !strings.Contains(report.Result.BotMatch, "Verified bot") {
		t.Fatalf("expected verified bot bypass, got %+v", report.Result)
	}
	if tr := findStageTrace(report.Stages, "bot"); tr == nil || tr.Outcome != "bypassed" {
		t.Fatalf("expected bot stage bypassed for verified bot, got %+v", tr)
	}

	// 5. Bot challenge mode: HTML request challenged without cookie, cleared with valid bot clearance cookie.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode": json.RawMessage(`"challenge"`),
		},
		Sample: &Sample{
			Address:   "192.0.2.33",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
			Headers:   map[string]string{"Accept": "text/html"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "bot challenge" || report.Result.Stage != "bot" {
		t.Fatalf("expected bot challenge without cookie, got %+v", report.Result)
	}
	rec := httptest.NewRecorder()
	e.issueClearanceCookie(rec, httptest.NewRequest("GET", "/", nil), "lab", "site", netip.MustParseAddr("192.0.2.33"), time.Now())
	var botCookie string
	for _, c := range rec.Result().Cookies() {
		if c.Name == botClearanceCookie {
			botCookie = c.Value
		}
	}
	if botCookie == "" {
		t.Fatal("failed to mint bot clearance cookie")
	}
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode": json.RawMessage(`"challenge"`),
		},
		Sample: &Sample{
			Address:   "192.0.2.33",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
			Headers:   map[string]string{"Accept": "text/html"},
			Cookies:   SampleCookies{botClearanceCookie: botCookie},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed" {
		t.Fatalf("expected bot clearance cookie to pass, got %+v", report.Result)
	}
	if tr := findStageTrace(report.Stages, "bot"); tr == nil || tr.Outcome != "passed" || tr.Reason != "bot challenge cleared" {
		t.Fatalf("expected bot clearance trace, got %+v", tr)
	}

	// 6. Bot throttle mode peek is strictly read-only and matches live exhaustion.
	for i := 0; i < 2; i++ {
		report, err = e.Simulate(SimulationInput{
			Environment: "lab",
			App:         "site",
			Sample: &Sample{
				Address:   "192.0.2.34",
				Method:    "GET",
				Path:      "/",
				UserAgent: "curl/8.5.0",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Result.Decision != "allowed with bot detection" {
			t.Fatalf("expected bot detection within throttle quota on simulate %d, got %+v", i, report.Result)
		}
		tr := findStageTrace(report.Stages, "bot")
		if tr == nil || tr.Outcome != "detected" || tr.Limit != 1 || tr.Remaining != 1 {
			t.Fatalf("expected read-only bot throttle quota 1/1 on simulate %d, got %+v", i, tr)
		}
	}
	// Consume the 1 live bot throttle token.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.34:5000"
	r.Header.Set("User-Agent", "curl/8.5.0")
	allowedRequest(e, w, r, "lab", "site", "")
	if w.Code != http.StatusOK {
		t.Fatalf("expected first throttled bot request to pass, got %d", w.Code)
	}
	// Now simulate must report bot rate limit blocked with remaining 0.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address:   "192.0.2.34",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "bot rate limit" || report.Result.Stage != "bot" {
		t.Fatalf("expected bot rate limit after quota exhaustion, got %+v", report.Result)
	}
	if tr := findStageTrace(report.Stages, "bot"); tr == nil || tr.Outcome != "blocked" || tr.Remaining != 0 {
		t.Fatalf("expected exhausted bot throttle trace, got %+v", tr)
	}
}

func TestSimulateDetectModeTemporaryBan(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab/site", `{"waf":"block","banAfter":1,"banMinutes":5,"botMode":"off"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Trigger a live WAF auto-ban for 192.0.2.77.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/?x=<script>alert(1)</script>", nil)
	r.RemoteAddr = "192.0.2.77:1234"
	allowedRequest(e, w, r, "lab", "site", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected WAF block to trigger ban, got %d", w.Code)
	}

	// Simulate in draft detect mode: blocklist must record "detected" and summary must reflect detection.
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"waf":        json.RawMessage(`"detect"`),
			"banAfter":   json.RawMessage(`1`),
			"banMinutes": json.RawMessage(`5`),
			"botMode":    json.RawMessage(`"off"`),
		},
		Sample: &Sample{
			Address: "192.0.2.77",
			Method:  "GET",
			Path:    "/clean",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bl := findStageTrace(report.Stages, "blocklist")
	if bl == nil || bl.Outcome != "detected" || bl.Reason != "temporary ban detect" {
		t.Fatalf("expected blocklist detected in detect mode, got %+v", bl)
	}
	if report.Result.Decision != "allowed with temporary ban detection" || report.Result.Stage != "blocklist" || report.Result.Reason != "temporary ban detect" {
		t.Fatalf("expected final summary to reflect detect-mode ban, got %+v", report.Result)
	}

	// Simulate in block mode: blocklist must block.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.77",
			Method:  "GET",
			Path:    "/clean",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bl = findStageTrace(report.Stages, "blocklist")
	if bl == nil || bl.Outcome != "blocked" || bl.ResetSeconds <= 0 || report.Result.Decision != "temporary ban" {
		t.Fatalf("expected enforcing temporary ban block, got trace=%+v result=%+v", bl, report.Result)
	}
}

func TestSimulateWAFClearanceExceptionsAndDetectOnly(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab/site", `{"waf":"challenge","threshold":5,"botMode":"off"}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without clearance cookie: WAF challenge.
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.80",
			Method:  "GET",
			Path:    "/search",
			Query:   "q=<script>alert(1)</script>",
			Headers: map[string]string{"Accept": "text/html"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "WAF challenge" || report.Result.Stage != "waf" {
		t.Fatalf("expected WAF challenge without clearance cookie, got %+v", report.Result)
	}

	// 2. With valid WAF clearance cookie: reports clearance instead of block, matching live Admit.
	clearance := e.issueClearanceValue("lab", "site", netip.MustParseAddr("192.0.2.80"), 15, time.Now())
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.80",
			Method:  "GET",
			Path:    "/search",
			Query:   "q=<script>alert(1)</script>",
			Headers: map[string]string{"Accept": "text/html"},
			Cookies: SampleCookies{challengeCookieHTTP: clearance},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wafTrace := findStageTrace(report.Stages, "waf")
	if report.Result.Decision != "allowed" || report.Result.Reason != "challenge cleared" {
		t.Fatalf("expected WAF challenge cleared, got %+v", report.Result)
	}
	if wafTrace == nil || wafTrace.Outcome != "passed" || wafTrace.Reason != "challenge cleared" {
		t.Fatalf("expected passed WAF trace on clearance, got %+v", wafTrace)
	}

	// Verify live Admit matches (200 allowed, reason "challenge cleared").
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
	r.RemoteAddr = "192.0.2.80:1234"
	r.Header.Set("Accept", "text/html")
	r.AddCookie(&http.Cookie{Name: challengeCookieHTTP, Value: clearance})
	allowedRequest(e, w, r, "lab", "site", "search")
	if w.Code != http.StatusOK {
		t.Fatalf("expected live cleared request to return 200, got %d", w.Code)
	}
	events := e.Events(state.Identity{Global: true}, "").Events
	if len(events) == 0 || events[len(events)-1].Reason != "challenge cleared" {
		t.Fatalf("expected live event reason challenge cleared, got %+v", events)
	}

	// 3. WAF exceptions and body inspection status (detect-only below threshold) match live evaluation.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"waf":              json.RawMessage(`"block"`),
			"threshold":        json.RawMessage(`5`),
			"bodyInspectBytes": json.RawMessage(`1024`),
			"bodyOverflow":     json.RawMessage(`"detect"`),
			"wafExceptions":    json.RawMessage(`[{"id":"allow-editor","paths":["prefix:/editor"],"ruleIds":["script-element"]}]`),
			"botMode":          json.RawMessage(`"off"`),
		},
		Sample: &Sample{
			Address:     "192.0.2.81",
			Method:      "POST",
			Path:        "/editor/save",
			ContentType: "text/plain",
			Body:        "<script>ok</script>" + strings.Repeat("a", 2048),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed with WAF detection" || report.Result.BodyInspection != "truncated" {
		t.Fatalf("expected detect-only truncated body verdict, got %+v", report.Result)
	}
	if len(report.Result.Exceptions) != 1 || report.Result.Exceptions[0] != "allow-editor" {
		t.Fatalf("expected matched WAF exception allow-editor, got %+v", report.Result.Exceptions)
	}
	wafTrace = findStageTrace(report.Stages, "waf")
	if wafTrace == nil || wafTrace.Outcome != "detected" || wafTrace.BodyInspection != "truncated" || len(wafTrace.Exceptions) != 1 {
		t.Fatalf("unexpected WAF trace with exception & truncated body: %+v", wafTrace)
	}
}

func TestSimulateRateRulesMatchedLimitAndReadOnly(t *testing.T) {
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
	if err = db.SavePolicy("owner", "lab/site", `{"botMode":"off","rateRules":[{"id":"api-burst","pathPrefix":"/api","methods":["POST"],"rate":2,"burst":2,"windowSeconds":60,"action":"block"}]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate twice before live traffic: matchedLimit reports api-burst and remaining stays 2/2.
	for i := 0; i < 2; i++ {
		report, err := e.Simulate(SimulationInput{
			Environment: "lab",
			App:         "site",
			Sample: &Sample{
				Address: "192.0.2.90",
				Method:  "POST",
				Path:    "/api/items",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Result.Decision != "allowed" {
			t.Fatalf("expected allowed on simulate %d, got %+v", i, report.Result)
		}
		if !strings.Contains(report.Result.MatchedLimit, "api-burst (/api) · 2 per 60s") {
			t.Fatalf("expected rateRule in matchedLimit, got %q", report.Result.MatchedLimit)
		}
		rateTrace := findStageTrace(report.Stages, "rate")
		if rateTrace == nil || rateTrace.Outcome != "passed" || rateTrace.Limit != 2 || rateTrace.Remaining != 2 || !strings.Contains(rateTrace.Detail, "api-burst") {
			t.Fatalf("unexpected rate trace on simulate %d: %+v", i, rateTrace)
		}
	}

	// Exhaust the 2 live tokens.
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/items", nil)
		r.RemoteAddr = "192.0.2.90:4000"
		allowedRequest(e, w, r, "lab", "site", "api/items")
		if w.Code != http.StatusOK {
			t.Fatalf("live request %d failed with %d", i, w.Code)
		}
	}

	// Simulate now reports rate limit blocked without mutating state.
	report, err := e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Sample: &Sample{
			Address: "192.0.2.90",
			Method:  "POST",
			Path:    "/api/items",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "rate limit" || report.Result.Stage != "rate" {
		t.Fatalf("expected rate limit after exhaustion, got %+v", report.Result)
	}

	// Detect-only rate rule reports detection summary when exhausted.
	report, err = e.Simulate(SimulationInput{
		Environment: "lab",
		App:         "site",
		Settings: Patch{
			"botMode":   json.RawMessage(`"off"`),
			"rateRules": json.RawMessage(`[{"id":"api-burst","pathPrefix":"/api","methods":["POST"],"rate":2,"burst":2,"windowSeconds":60,"action":"detect"}]`),
		},
		Sample: &Sample{
			Address: "192.0.2.90",
			Method:  "POST",
			Path:    "/api/items",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "allowed with rate detection" || report.Result.Stage != "rate" || report.Result.Reason != "rate limit detect" {
		t.Fatalf("expected detect-only rate rule verdict, got %+v", report.Result)
	}
}

func TestSimulateParityAcrossAllDefaultStages(t *testing.T) {
	cases := []struct {
		name         string
		policyJSON   string
		sample       Sample
		wantStage    string
		wantDecision string
		wantStatus   int
	}{
		{
			name:         "address",
			policyJSON:   `{"deny":["192.0.2.100"],"botMode":"off"}`,
			sample:       Sample{Address: "192.0.2.100", Method: "GET", Path: "/"},
			wantStage:    "address",
			wantDecision: "address restriction",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "method",
			policyJSON:   `{"methods":["GET"],"botMode":"off"}`,
			sample:       Sample{Address: "192.0.2.101", Method: "POST", Path: "/"},
			wantStage:    "method",
			wantDecision: "method restriction",
			wantStatus:   http.StatusMethodNotAllowed,
		},
		{
			name:         "path",
			policyJSON:   `{"paths":["prefix:/admin"],"botMode":"off"}`,
			sample:       Sample{Address: "192.0.2.102", Method: "GET", Path: "/admin/panel"},
			wantStage:    "path",
			wantDecision: "path restriction",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "country",
			policyJSON:   `{"denyCountries":["DE"],"botMode":"off"}`,
			sample:       Sample{Address: "192.0.2.103", Method: "GET", Path: "/"},
			wantStage:    "country",
			wantDecision: "country restriction",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "bot",
			policyJSON:   `{"botMode":"block","botThreshold":50}`,
			sample:       Sample{Address: "192.0.2.104", Method: "GET", Path: "/", UserAgent: "curl/8.5.0"},
			wantStage:    "bot",
			wantDecision: "bot block",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "waf",
			policyJSON:   `{"waf":"block","threshold":5,"botMode":"off"}`,
			sample:       Sample{Address: "192.0.2.105", Method: "GET", Path: "/search", Query: "q=<script>1</script>"},
			wantStage:    "waf",
			wantDecision: "WAF block",
			wantStatus:   http.StatusForbidden,
		},
		{
			name:         "exception",
			policyJSON:   `{"alwaysAllow":["192.0.2.106"],"deny":["192.0.2.0/24"],"waf":"block","botMode":"block"}`,
			sample:       Sample{Address: "192.0.2.106", Method: "GET", Path: "/", UserAgent: "curl/8.5.0", Query: "q=<script>1</script>"},
			wantStage:    "exception",
			wantDecision: "global address exception",
			wantStatus:   http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{
				layers: map[string]string{"*": tc.policyJSON},
				cache:  map[string]*policy{},
				bans:   newBans(),
			}
			e.countries.current.Store(&countryTable{
				networks: map[netip.Prefix]string{
					netip.MustParsePrefix("192.0.2.103/32"): "DE",
				},
				widths: []int{32},
			})

			// 1. Run Simulate first and verify zero events / zero bans mutated.
			rep, err := e.Simulate(SimulationInput{Sample: &tc.sample})
			if err != nil {
				t.Fatal(err)
			}
			if rep.Result.Stage != tc.wantStage || rep.Result.Decision != tc.wantDecision {
				t.Fatalf("simulate mismatch: got stage=%q decision=%q, want stage=%q decision=%q", rep.Result.Stage, rep.Result.Decision, tc.wantStage, tc.wantDecision)
			}
			if window := e.Events(state.Identity{Global: true}, ""); len(window.Events) != 0 {
				t.Fatalf("simulate mutated event history: %d events", len(window.Events))
			}

			// 2. Run live Admit on identical request and verify parity.
			req, pathPart, err := buildSampleRequest(&tc.sample)
			if err != nil {
				t.Fatal(err)
			}
			req.RemoteAddr = tc.sample.Address + ":12345"
			w := httptest.NewRecorder()
			allowedRequest(e, w, req, "", "", strings.TrimPrefix(pathPart, "/"))
			if w.Code != tc.wantStatus {
				t.Fatalf("live status mismatch: got %d, want %d", w.Code, tc.wantStatus)
			}
			events := e.Events(state.Identity{Global: true}, "").Events
			if len(events) != 1 {
				t.Fatalf("expected 1 live event, got %d", len(events))
			}
			if events[0].Stage != tc.wantStage {
				t.Fatalf("live vs simulate stage mismatch: live=%q simulate=%q", events[0].Stage, rep.Result.Stage)
			}
			if events[0].Reason != rep.Result.Reason {
				t.Fatalf("live vs simulate reason mismatch: live=%q simulate=%q", events[0].Reason, rep.Result.Reason)
			}
		})
	}
}

func BenchmarkEvaluateLiveHotPath(b *testing.B) {
	e := &Engine{
		layers: map[string]string{"*": `{"botMode":"off","waf":"off"}`},
		cache:  map[string]*policy{},
		bans:   newBans(),
	}
	p := e.lookup("lab", "site")
	ip := netip.MustParseAddr("192.0.2.10")
	req := httptest.NewRequest("GET", "/hello", nil)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev := Event{Environment: "lab", App: "site"}
		eval := evaluation{
			ip:     ip,
			method: "GET",
			path:   "/hello",
			event:  &ev,
			req:    req,
			now:    now,
		}
		if res := e.evaluate(p, &eval); res != "allowed" {
			b.Fatalf("unexpected decision %q", res)
		}
	}
}
