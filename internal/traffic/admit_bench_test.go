package traffic

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestConcurrencyBypassAndPerAppIsolation(t *testing.T) {
	// Default policy has InFlight == 0: Admit/Close must bypass concurrency tracking completely.
	e := &Engine{cache: map[string]*policy{}, layers: map[string]string{}}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "198.51.100.10:12345"
	w := httptest.NewRecorder()
	adm := e.Admit(w, r, "lab", "default-app", "")
	if adm == nil {
		t.Fatalf("expected admission, got code %d", w.Code)
	}
	if adm.reserved {
		t.Fatal("expected Admission.reserved=false when policy.InFlight == 0")
	}
	empty := true
	e.concurrent.active.Range(func(_, _ any) bool {
		empty = false
		return false
	})
	if !empty {
		t.Fatal("expected concurrency map to remain untouched when InFlight == 0")
	}
	adm.Close()
	adm.Close() // idempotent

	// With InFlight > 0, distinct apps enforce independent limits concurrently.
	e2 := &Engine{
		cache: map[string]*policy{},
		layers: map[string]string{
			"*": `{"inFlight":2}`,
		},
	}
	apps := []string{"app-a", "app-b", "app-c", "app-d"}
	var wg sync.WaitGroup
	for _, app := range apps {
		wg.Add(1)
		go func(app string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = "198.51.100.11:12345"
			a1 := e2.Admit(httptest.NewRecorder(), req, "lab", app, "")
			a2 := e2.Admit(httptest.NewRecorder(), req, "lab", app, "")
			if a1 == nil || a2 == nil || !a1.reserved || !a2.reserved {
				t.Errorf("app %s failed to admit within limit=2", app)
				return
			}
			w3 := httptest.NewRecorder()
			if a3 := e2.Admit(w3, req, "lab", app, ""); a3 != nil || w3.Code != http.StatusServiceUnavailable {
				t.Errorf("app %s expected 503 at limit=2, got adm=%v code=%d", app, a3, w3.Code)
			}
			a1.Close()
			a1.Close() // double close must not decrement twice
			a4 := e2.Admit(httptest.NewRecorder(), req, "lab", app, "")
			if a4 == nil {
				t.Errorf("app %s expected admission after releasing one slot", app)
				return
			}
			a2.Close()
			a4.Close()
		}(app)
	}
	wg.Wait()
}

func TestLimiterShardedConcurrentAccessAndDailySecret(t *testing.T) {
	p, v := resolve(map[string]string{
		"*": `{"perMinute":1000,"botThrottlePerMinute":1000,"rateRules":[{"id":"hdr","pathPrefix":"/api","rate":1000,"burst":1000,"windowSeconds":60,"keyBy":"header:X-Key","action":"block"}]}`,
	}, "lab", "one")
	if v.Invalid {
		t.Fatal("unexpected invalid policy")
	}

	var l limiter
	day1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)

	// Concurrent evaluateRate, penalize, peek, and chargeBot across many distinct keys.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 100 {
				ip := netip.AddrFrom4([4]byte{198, 51, byte(worker), byte(i + 1)})
				r := httptest.NewRequest(http.MethodGet, "/api/data", nil)
				r.Header.Set("X-Key", fmt.Sprintf("key-%d-%d", worker, i%16))
				w := httptest.NewRecorder()
				out := l.evaluateRate(w, r, p, ip, http.MethodGet, day1, "lab/one", "/api/data", false)
				if out.action != "" {
					t.Errorf("unexpected rejection: %+v", out)
					return
				}
				_ = l.peek(r, p, ip, http.MethodGet, day1, "lab/one", "/api/data", false)
				if target, ok := selectPenaltyTarget(out.targets); ok {
					_ = l.penalizeTarget(target, 1, day1)
				}
				_ = l.chargeBot(httptest.NewRecorder(), p, ip, day1, "lab/one")
			}
		}(g)
	}
	wg.Wait()

	// Verify dailySecret stability within same day and rotation across UTC day boundary.
	h1 := l.secret.hash("lab/one", "header:X-Key", "token-a", day1)
	h2 := l.secret.hash("lab/one", "header:X-Key", "token-a", day1.Add(time.Hour))
	if h1 == "" || h1 != h2 {
		t.Fatalf("same-day hash mismatch: %q vs %q", h1, h2)
	}
	h3 := l.secret.hash("lab/one", "header:X-Key", "token-a", day2)
	if h3 == "" || h3 == h1 {
		t.Fatalf("expected daily secret rotation across UTC day, got %q", h3)
	}
}

func TestShardedHistoryAnalyticsMetricsAndBursts(t *testing.T) {
	e := &Engine{}
	now := time.Unix(1700000025, 0)
	ip := netip.MustParseAddr("198.51.100.42")

	var callbackCount atomic.Int64
	e.OnSecurityEvent(func(ev Event) {
		if ev.Address != "" {
			t.Errorf("callback leaked raw IP address: %q", ev.Address)
		}
		callbackCount.Add(1)
	})

	apps := []struct{ env, app string }{
		{"prod", "a"},
		{"prod", "b"},
		{"staging", "c"},
		{"lab", "d"},
	}
	const perApp = 25
	var wg sync.WaitGroup
	for idx, target := range apps {
		wg.Add(1)
		go func(idx int, env, app string) {
			defer wg.Done()
			for i := range perApp {
				ev := Event{
					Environment: env,
					App:         app,
					Action:      "detected",
					Stage:       "waf",
					Reason:      "WAF match",
					Score:       5,
					Threshold:   5,
					Matches:     []Match{{ID: fmt.Sprintf("custom-%d-%02d", idx, i), Score: 5}},
				}
				e.history.record(ev, ip, now)
			}
		}(idx, target.env, target.app)
	}
	wg.Wait()

	// Clear callback and ensure subsequent events don't invoke it.
	e.OnSecurityEvent(nil)
	e.history.record(Event{Environment: "prod", App: "a", Action: "blocked", Stage: "rate", Reason: "rate limit"}, ip, now)

	if got := callbackCount.Load(); got != int64(len(apps)*perApp) {
		t.Fatalf("callback count = %d, want %d", got, len(apps)*perApp)
	}

	u := state.Identity{Global: true}
	report := e.Analytics(u, "", now)
	if report.Total.Detected != len(apps)*perApp || report.Total.Blocked != 1 {
		t.Fatalf("unexpected analytics total: %+v", report.Total)
	}
	for _, target := range apps {
		if c := report.Apps[scope(target.env, target.app)].Detected; c != perApp {
			t.Fatalf("app %s/%s detected = %d, want %d", target.env, target.app, c, perApp)
		}
	}

	// Verify SecOpsMetrics merges across shards and enforces global custom rule label cap.
	metrics := e.SecOpsMetrics(now)
	if len(metrics.RuleMatches) != maxCustomRuleMetricLabels+1 {
		t.Fatalf("expected %d rule labels across shards, got %d", maxCustomRuleMetricLabels+1, len(metrics.RuleMatches))
	}
	var totalRuleMatches uint64
	for _, rm := range metrics.RuleMatches {
		totalRuleMatches += rm.Count
	}
	if totalRuleMatches != uint64(len(apps)*perApp) {
		t.Fatalf("total rule matches = %d, want %d", totalRuleMatches, len(apps)*perApp)
	}

	// Verify SecuritySignals detects WAF bursts across all sharded apps.
	_, bursts := e.SecuritySignals(now)
	for _, target := range apps {
		if !bursts[scope(target.env, target.app)] {
			t.Fatalf("expected WAF burst signal for %s/%s", target.env, target.app)
		}
	}
}

func TestIsCuratedRuleIDO1Lookup(t *testing.T) {
	b := embeddedWAFBundle()
	if len(b.ruleIDs) != len(b.rules) || len(b.ruleIDs) == 0 {
		t.Fatalf("expected precomputed ruleIDs map matching %d rules, got %d", len(b.rules), len(b.ruleIDs))
	}
	for _, r := range b.rules {
		if !isCuratedRuleID(nil, r.id) {
			t.Fatalf("expected curated rule %q to match", r.id)
		}
	}
	if isCuratedRuleID(nil, "custom-nonexistent-rule") {
		t.Fatal("unexpected match for non-curated rule")
	}
	// Fallback when a bundle is constructed without ruleIDs map.
	manual := &wafBundle{rules: []rule{{id: "manual-rule"}}}
	if !isCuratedRuleID(manual, "manual-rule") || isCuratedRuleID(manual, "other") {
		t.Fatal("fallback scan failed for manual wafBundle")
	}
}

func BenchmarkAdmitCloseParallelDefault(b *testing.B) {
	e := &Engine{cache: map[string]*policy{}, layers: map[string]string{}}
	apps := []struct{ env, app string }{
		{"prod", "alpha"},
		{"prod", "beta"},
		{"staging", "gamma"},
		{"staging", "delta"},
		{"lab", "epsilon"},
		{"lab", "zeta"},
		{"dev", "eta"},
		{"dev", "theta"},
	}
	for _, a := range apps {
		_ = e.lookup(a.env, a.app)
	}
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := seq.Add(1)
		app := apps[idx%uint64(len(apps))]
		ip := fmt.Sprintf("198.51.100.%d:44321", (idx%250)+1)
		u := &url.URL{Path: "/index.html"}
		for pb.Next() {
			r := &http.Request{
				Method:     http.MethodGet,
				Host:       "example.test",
				RemoteAddr: ip,
				URL:        u,
				Header:     http.Header{},
			}
			w := httptest.NewRecorder()
			adm := e.Admit(w, r, app.env, app.app, "index.html")
			if adm == nil {
				b.Fatalf("unexpected rejection: code=%d", w.Code)
			}
			adm.Close()
		}
	})
}

func BenchmarkAdmitCloseParallelWithRates(b *testing.B) {
	e := &Engine{
		cache: map[string]*policy{},
		layers: map[string]string{
			"*": `{"perMinute":1000000,"rateRules":[{"id":"api","pathPrefix":"/api","rate":1000000,"burst":1000000,"windowSeconds":60,"keyBy":"ip","action":"block"}]}`,
		},
	}
	apps := []struct{ env, app string }{
		{"prod", "alpha"},
		{"prod", "beta"},
		{"staging", "gamma"},
		{"staging", "delta"},
		{"lab", "epsilon"},
		{"lab", "zeta"},
		{"dev", "eta"},
		{"dev", "theta"},
	}
	for _, a := range apps {
		_ = e.lookup(a.env, a.app)
	}
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := seq.Add(1)
		app := apps[idx%uint64(len(apps))]
		ip := fmt.Sprintf("198.51.100.%d:44321", (idx%250)+1)
		u := &url.URL{Path: "/api/items"}
		for pb.Next() {
			r := &http.Request{
				Method:     http.MethodGet,
				Host:       "example.test",
				RemoteAddr: ip,
				URL:        u,
				Header:     http.Header{},
			}
			w := httptest.NewRecorder()
			adm := e.Admit(w, r, app.env, app.app, "api/items")
			if adm == nil {
				b.Fatalf("unexpected rejection: code=%d", w.Code)
			}
			adm.Close()
		}
	})
}
