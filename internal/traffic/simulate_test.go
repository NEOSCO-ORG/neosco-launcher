package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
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

func TestSimulateBotStageAndBotExceptions(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*": `{
				"botMode": "block",
				"botExceptions": [
					{
						"id": "webhook-partner",
						"paths": ["prefix:/webhooks/"],
						"methods": ["POST"],
						"headers": ["X-Webhook-Signature"],
						"sources": ["198.51.100.0/24"]
					}
				]
			}`,
		},
		cache: map[string]*policy{},
		bans:  newBans(),
	}

	// 1. Matching BotException bypasses bot stage in Simulate.
	repAllowed, err := e.Simulate(SimulationInput{
		Sample: &Sample{
			Address:   "198.51.100.42",
			Method:    "POST",
			Path:      "/webhooks/events",
			UserAgent: "sqlmap/1.8",
			Headers:   map[string]string{"X-Webhook-Signature": "hmac-ok"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if repAllowed.Result.Decision != "allowed" {
		t.Fatalf("expected allowed via botException, got %+v", repAllowed.Result)
	}
	var botStage *StageTrace
	for i := range repAllowed.Stages {
		if repAllowed.Stages[i].Stage == "bot" {
			botStage = &repAllowed.Stages[i]
			break
		}
	}
	if botStage == nil || botStage.Outcome != "bypassed" || !strings.Contains(botStage.Detail, "webhook-partner") {
		t.Fatalf("unexpected bot stage trace for exception: %+v", botStage)
	}

	// 2. Non-matching request (missing header) is blocked at bot stage.
	repBlocked, err := e.Simulate(SimulationInput{
		Sample: &Sample{
			Address:   "198.51.100.42",
			Method:    "POST",
			Path:      "/webhooks/events",
			UserAgent: "sqlmap/1.8",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if repBlocked.Result.Decision != "bot block" || repBlocked.Result.Stage != "bot" || repBlocked.Result.Score < 60 {
		t.Fatalf("expected bot block when exception header missing, got %+v", repBlocked.Result)
	}

	// 3. Detect mode reports "allowed with bot detection" and stage "bot".
	repDetect, err := e.Simulate(SimulationInput{
		Settings: Patch{"botMode": json.RawMessage(`"detect"`)},
		Sample: &Sample{
			Address:   "203.0.113.10",
			Method:    "GET",
			Path:      "/articles",
			UserAgent: "CustomScraper/1.0",
			Headers:   map[string]string{"Accept": "text/html"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if repDetect.Result.Decision != "allowed with bot detection" || repDetect.Result.Stage != "bot" || repDetect.Result.Score < 50 {
		t.Fatalf("expected allowed with bot detection, got %+v", repDetect.Result)
	}
}
