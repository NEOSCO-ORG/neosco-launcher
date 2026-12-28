package traffic

import (
	"encoding/json"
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
