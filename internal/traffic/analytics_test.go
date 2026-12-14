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
	if result := e.Analytics(u, "", now); result.Total.Allowed != capacity || result.Total.Blocked != 0 {
		t.Fatal("expired entries retained")
	}
}
