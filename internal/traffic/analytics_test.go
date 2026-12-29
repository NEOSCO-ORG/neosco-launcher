package traffic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestTrafficAnalytics(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	ip := netip.MustParseAddr("192.0.2.1")
	record := func(env, action string, at time.Time) {
		e.history.record(Event{Environment: env, App: "one", Action: action, Reason: "reason-" + env, Matches: []Match{{ID: "rule-" + env, Score: 1}}}, ip, at)
	}
	record("lab", "allowed", now.Add(-15*time.Minute))
	record("lab", "blocked", now.Add(-14*time.Minute))
	record("lab", "detected", now)
	record("other", "blocked", now)
	record("secret", "blocked", now)
	u := state.Identity{Roles: map[string]string{"lab": "operator", "other": "viewer"}}
	report := e.Analytics(u, "", now)
	if report.Total != (Counts{Blocked: 2, Detected: 1}) || report.Minutes[0].Blocked != 1 || report.Minutes[14].Detected != 1 || report.Matches["rule-lab"] != 2 || report.Reasons["reason-lab"] != 1 || report.Apps["other/one"].Blocked != 1 {
		t.Fatal(report)
	}
	raw, _ := json.Marshal(report)
	for _, word := range []string{"secret", "reason-other", "rule-other", ip.String(), "client"} {
		if strings.Contains(string(raw), word) {
			t.Fatal("aggregate disclosure", word)
		}
	}
	if e.Analytics(u, "lab", now).Total.Blocked != 1 {
		t.Fatal("filter")
	}
	for range capacity {
		record("lab", "allowed", now)
	}
	if result := e.Analytics(u, "", now); result.Total.Allowed != capacity || result.Total.Blocked != 2 || result.Total.Detected != 1 {
		t.Fatal("decoupled buckets truncated earlier events", result.Total)
	}
}

func TestAnalyticsAndBurstNoTruncation(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	ip := netip.MustParseAddr("192.0.2.10")
	// Record 15 WAF threshold-crossing detections at the start of the minute.
	for range 15 {
		e.history.record(Event{
			Environment: "lab",
			App:         "one",
			Action:      "detected",
			Stage:       "waf",
			Reason:      "WAF match",
			Score:       5,
			Threshold:   5,
			Matches:     []Match{{ID: "script-element", Score: 5, Target: "query"}},
		}, ip, now)
	}
	// Follow with 4,985 allowed requests in the same minute, wrapping the 2,000-entry ring more than twice.
	for range 4985 {
		e.history.record(Event{
			Environment: "lab",
			App:         "one",
			Action:      "allowed",
			Reason:      "allowed",
		}, ip, now)
	}
	u := state.Identity{Global: true}
	report := e.Analytics(u, "", now)
	if report.Total.Allowed != 4985 || report.Total.Detected != 15 || report.Total.Blocked != 0 {
		t.Fatalf("expected 5000 total events without truncation, got %+v", report.Total)
	}
	if report.Minutes[14].Allowed != 4985 || report.Minutes[14].Detected != 15 {
		t.Fatalf("unexpected current minute counts: %+v", report.Minutes[14])
	}
	if report.Matches["script-element"] != 15 {
		t.Fatalf("expected 15 script-element matches, got %d", report.Matches["script-element"])
	}
	_, bursts := e.SecuritySignals(now)
	if !bursts["lab/one"] {
		t.Fatal("expected 1-minute WAF burst signal after ring buffer wrap")
	}
}

func TestSecOpsMetricsCardinalityCap(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	ip := netip.MustParseAddr("192.0.2.11")
	for i := range 20 {
		ruleID := "custom-" + string(rune('a'+i))
		e.history.record(Event{
			Environment: "lab",
			App:         "one",
			Action:      "blocked",
			Stage:       "waf",
			Reason:      "WAF block",
			Matches:     []Match{{ID: ruleID, Score: 5, Target: "query"}},
		}, ip, now)
	}
	e.history.record(Event{
		Environment: "lab",
		App:         "one",
		Action:      "blocked",
		Stage:       "rate",
		Reason:      "rate limit",
	}, ip, now)
	snap := e.SecOpsMetrics(now)
	if len(snap.RuleMatches) != maxCustomRuleMetricLabels+1 {
		t.Fatalf("expected %d rule labels (16 custom + custom-other), got %d: %+v", maxCustomRuleMetricLabels+1, len(snap.RuleMatches), snap.RuleMatches)
	}
	var otherCount uint64
	for _, rm := range snap.RuleMatches {
		if rm.RuleID == "custom-other" {
			otherCount = rm.Count
		}
	}
	if otherCount != 4 {
		t.Fatalf("expected 4 overflow matches in custom-other, got %d", otherCount)
	}
	if len(snap.RateLimits) != 1 || snap.RateLimits[0].Count != 1 {
		t.Fatalf("expected 1 rate limit rejection, got %+v", snap.RateLimits)
	}
}

func TestSecOpsMetricsBotSignalsAndActiveWAFBundle(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	ip := netip.MustParseAddr("192.0.2.12")

	// Install an updated active WAF bundle containing a new curated rule not in the embedded baseline.
	updatedBundle := &wafBundle{
		version: "2026.12.28",
		rules:   []rule{{id: "updated-bundle-sqli", score: 5}},
	}
	e.wafBundle.Store(&wafBundleState{bundle: updatedBundle, source: "remote"})
	e.history.wafBundle = &e.wafBundle

	botSignals := []string{
		"bot-missing-ua",
		"bot-headless-ua",
		"bot-automation-ua",
		"bot-short-ua",
		"bot-headless-ch-ua",
		"bot-missing-accept",
		"bot-missing-accept-language",
		"bot-missing-accept-encoding",
		"bot-missing-sec-fetch",
		"bot-missing-sec-ch-ua",
		"bot-protocol-mismatch",
		"bot-h2-connection-header",
		"bot-accept-mismatch",
	}
	for _, sig := range botSignals {
		e.recordEvent(Event{
			Environment: "lab",
			App:         "one",
			Action:      "challenged",
			Stage:       "bot",
			Reason:      "bot challenge",
			Status:      429,
			Matches:     []Match{{ID: sig, Score: 20, Target: "headers"}},
		}, ip, now)
	}

	// Match the rule from the updated active WAF bundle.
	e.recordEvent(Event{
		Environment: "lab",
		App:         "one",
		Action:      "blocked",
		Stage:       "waf",
		Reason:      "WAF block",
		Status:      403,
		Matches:     []Match{{ID: "updated-bundle-sqli", Score: 5, Target: "query"}},
	}, ip, now)

	// Fire all 16 custom WAF rule slots.
	for i := range maxCustomRuleMetricLabels {
		ruleID := "custom-rule-" + string(rune('a'+i))
		e.recordEvent(Event{
			Environment: "lab",
			App:         "one",
			Action:      "blocked",
			Stage:       "waf",
			Reason:      "WAF block",
			Status:      403,
			Matches:     []Match{{ID: ruleID, Score: 5, Target: "query"}},
		}, ip, now)
	}

	snap := e.SecOpsMetrics(now)
	if len(snap.BotSignals) != len(botSignals) {
		t.Fatalf("expected %d bot signals, got %d: %+v", len(botSignals), len(snap.BotSignals), snap.BotSignals)
	}
	for _, rm := range snap.RuleMatches {
		if isBotSignalID(rm.RuleID) {
			t.Fatalf("bot signal %q leaked into WAF RuleMatches", rm.RuleID)
		}
		if rm.RuleID == "custom-other" {
			t.Fatalf("unexpected custom-other overflow; bot signals or updated bundle consumed custom slots: %+v", snap.RuleMatches)
		}
	}
	// Expect 16 custom rules + 1 updated-bundle-sqli = 17 distinct RuleMatches.
	if len(snap.RuleMatches) != maxCustomRuleMetricLabels+1 {
		t.Fatalf("expected %d RuleMatches (16 custom + 1 updated bundle), got %d: %+v", maxCustomRuleMetricLabels+1, len(snap.RuleMatches), snap.RuleMatches)
	}
}

func TestChallengeEventsForwardingAndStatus(t *testing.T) {
	db, err := state.Open(t.TempDir()+"/state", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SavePolicy("owner", "*", `{
		"waf":"challenge",
		"challengeDifficulty":8,
		"challengeTTL":10,
		"botMode":"challenge",
		"rateRules":[{"id":"rl-chal","pathPrefix":"/limited","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]
	}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	var forwarded []Event
	e.OnSecurityEvent(func(ev Event) {
		forwarded = append(forwarded, ev)
	})

	// 1. Bot challenge (HTML request with automation UA).
	botReq := scraperRequest("GET", "/docs", "192.0.2.40")
	botW := httptest.NewRecorder()
	if allowedRequest(e, botW, botReq, "lab", "site", "docs") {
		t.Fatal("expected bot challenge")
	}
	if botW.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for bot challenge, got %d", botW.Code)
	}

	// 2. Rate challenge (browser request exhausting burst=1 on /limited).
	for i := range 2 {
		r := browserRequest("GET", "/limited")
		r.RemoteAddr = "192.0.2.41:4000"
		w := httptest.NewRecorder()
		admitted := allowedRequest(e, w, r, "lab", "site", "limited")
		if i == 0 && !admitted {
			t.Fatalf("first request should be allowed, got %d", w.Code)
		}
		if i == 1 && (admitted || w.Code != http.StatusTooManyRequests) {
			t.Fatalf("second request should trigger 429 rate challenge, got admitted=%v code=%d", admitted, w.Code)
		}
	}

	// 3. WAF challenge issuance (browser HTML request with XSS payload).
	wafReq := browserRequest("GET", "/search?q=%3Cscript%3E")
	wafReq.RemoteAddr = "192.0.2.42:4000"
	wafW := httptest.NewRecorder()
	if allowedRequest(e, wafW, wafReq, "lab", "site", "search") || wafW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 WAF challenge, got %d", wafW.Code)
	}

	// 4. WAF challenge verification failures: GET -> 405, invalid POST -> 403.
	getVerify := browserRequest("GET", "/.well-known/neosco-challenge")
	getVerify.RemoteAddr = "192.0.2.42:4001"
	getVerifyW := httptest.NewRecorder()
	allowedRequest(e, getVerifyW, getVerify, "lab", "site", ".well-known/neosco-challenge")
	if getVerifyW.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET verify, got %d", getVerifyW.Code)
	}

	postVerify := httptest.NewRequest("POST", "/.well-known/neosco-challenge", strings.NewReader("token=bad&nonce=0"))
	postVerify.RemoteAddr = "192.0.2.42:4002"
	postVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postVerifyW := httptest.NewRecorder()
	allowedRequest(e, postVerifyW, postVerify, "lab", "site", ".well-known/neosco-challenge")
	if postVerifyW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad POST verify, got %d", postVerifyW.Code)
	}

	// Verify all 5 challenge events were forwarded with Action="challenged", true Status, redacted Address, and Client hash.
	wantReasons := []struct {
		reason string
		status int
	}{
		{"bot challenge", 429},
		{"rate challenge", 429},
		{"WAF challenge", 403},
		{"challenge method not allowed", 405},
		{"challenge failed", 403},
	}
	if len(forwarded) != len(wantReasons) {
		t.Fatalf("expected %d forwarded challenged events, got %d: %+v", len(wantReasons), len(forwarded), forwarded)
	}
	for i, want := range wantReasons {
		got := forwarded[i]
		if got.Action != "challenged" || got.Reason != want.reason || got.Status != want.status {
			t.Fatalf("event[%d] = {Action:%q Reason:%q Status:%d}, want {Action:\"challenged\" Reason:%q Status:%d}",
				i, got.Action, got.Reason, got.Status, want.reason, want.status)
		}
		if got.Address != "" || got.Client == "" {
			t.Fatalf("event[%d] must have redacted Address and non-empty Client hash, got Address=%q Client=%q", i, got.Address, got.Client)
		}
	}

	// Rate challenges must NOT increment rate-limit rejection counters.
	snap := e.SecOpsMetrics(time.Now())
	if len(snap.RateLimits) != 0 {
		t.Fatalf("expected zero RateLimits for rate challenge, got %+v", snap.RateLimits)
	}
	// Analytics must count all 5 challenged events.
	report := e.Analytics(state.Identity{Global: true}, "", time.Now())
	if report.Total.Challenged != 5 {
		t.Fatalf("expected Analytics.Total.Challenged == 5, got %+v", report.Total)
	}
}

func TestReviewScopeAndGrouping(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	u := state.Identity{Roles: map[string]string{"lab": "operator", "other": "viewer", "two": "admin"}}
	e.acks.entries = map[ackKey]state.Acknowledgment{{"lab", "one", "a", "/done"}: {}}
	record := func(env, path, action string, at time.Time, ids ...string) {
		ev := Event{Environment: env, App: "one", Path: path, Action: action, Reason: "rate", Host: "private", Client: "private"}
		for _, id := range ids {
			ev.Matches = append(ev.Matches, Match{ID: id})
		}
		e.history.record(ev, netip.MustParseAddr("192.0.2.1"), at)
	}
	record("lab", "/test?private", "detected", now.Add(-time.Minute), "b", "a")
	record("lab", "/test", "detected", now, "a", "b")
	record("lab", "/test", "blocked", now, "b", "a")
	record("lab", "/done", "blocked", now, "a", "b")
	record("lab", "/old", "blocked", now.Add(-15*time.Minute))
	record("lab", "/ok", "allowed", now)
	record("other", "/private", "blocked", now)
	record("hidden", "/private", "blocked", now)
	record("two", "/two", "challenged", now)
	q := e.Review(u, "", now)
	raw, _ := json.Marshal(q)
	if q.Total != 3 || q.Events != 4 || q.Groups[0] != (ReviewGroup{Environment: "lab", App: "one", Action: "detected", Rule: "a,b", Path: "/test", Count: 2, Last: now.UnixMilli()}) || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "192.0.2.1") {
		t.Fatal(string(raw))
	}
	if e.Review(u, "lab", now).Total != 2 || e.Review(u, "other", now).Total != 0 {
		t.Fatal("incorrect review scope")
	}
	for i := range 10 {
		record("lab", "/"+string(rune('a'+i)), "blocked", now)
	}
	if q := e.Review(u, "lab", now); q.Total != 12 || len(q.Groups) != 8 || q.Events != 13 {
		t.Fatal(q)
	}
}

func TestReviewFollowsRetentionWhileTotalsSurvive(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	u := state.Identity{Global: true}
	e.history.record(Event{Environment: "lab", App: "one", Action: "blocked", Reason: "method"}, netip.Addr{}, now)
	for range capacity {
		e.history.record(Event{Environment: "lab", App: "one", Action: "allowed"}, netip.Addr{}, now)
	}
	if e.Analytics(u, "", now).Total.Blocked != 1 || e.Review(u, "", now).Events != 0 {
		t.Fatal("retired event should contribute only to aggregate counts")
	}
}
