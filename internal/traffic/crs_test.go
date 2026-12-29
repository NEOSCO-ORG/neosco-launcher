package traffic

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestManagedBaseline(t *testing.T) {
	s := defaults()
	s.WAFProfile = "crs"
	p, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"GET", "TRACE"} {
		r := httptest.NewRequest(verb, "https://example.test/home", nil)
		r.Header.Set("User-Agent", "Launcher-Test/1.0")
		r.Header.Set("Accept", "text/html")
		outcome := p.evalWAF(verb, "/home", netip.MustParseAddr("192.0.2.1"), r, nil, "", "")
		t.Logf("%s %+v", verb, outcome)
		if outcome.blocked || (verb == "GET" && outcome.score != 0) || (verb == "TRACE" && outcome.score < 5) {
			t.Fatal(outcome)
		}
	}
}

func TestManagedScopeIsolation(t *testing.T) {
	s := defaults()
	s.WAFProfile = "crs"
	s.WAF = "block"
	primary, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	s.Exclude = []string{"crs-911100:/status"}
	excluded, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	if primary.managed != excluded.managed || len(primary.rules) != 0 {
		t.Fatal("managed baseline must be shared and replace curated rules")
	}
	s.Exclude = nil
	s.WAFDisabledRules = []string{"crs-911100"}
	disabled, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		p       *policy
		path    string
		blocked bool
	}{
		{"first", primary, "/status", true},
		{"exclude", excluded, "/status", false},
		{"other path", excluded, "/other", true},
		{"disabled", disabled, "/other", false},
		{"unaffected", primary, "/status", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for range 5 {
				r := httptest.NewRequest("TRACE", "https://example.test"+tc.path, nil)
				r.Header.Set("User-Agent", "Launcher-Test/1.0")
				r.Header.Set("Accept", "text/html")
				got := tc.p.evalWAF("TRACE", tc.path, netip.MustParseAddr("192.0.2.1"), r, nil, "", "")
				if got.blocked != tc.blocked || (got.score >= 5) != tc.blocked {
					t.Fatal(got)
				}
			}
		})
	}
}

func TestManagedCatalog(t *testing.T) {
	rules := managedCatalog()
	if len(rules) < 100 {
		t.Fatal("missing managed catalog", len(rules))
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		if seen[rule.ID] || rule.Description == "" || rule.Paranoia < 1 || rule.Paranoia > 4 {
			t.Fatal(rule)
		}
		seen[rule.ID] = true
	}
	if !seen["crs-911100"] {
		t.Fatal("method policy missing")
	}
	t.Log(len(rules), "inbound rules listed")
}

func TestManagedDefaultAndExistingInstallation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	view, err := e.Edit("owner", Input{Action: "inspect"})
	if err != nil || view.CRSVersion == "" || len(view.CRSRules) == 0 || view.Effective.WAFProfile != "crs" || view.Effective.WAF != "detect" || view.Effective.WAFParanoia != 1 || view.Effective.Threshold != 5 {
		t.Fatal("fresh profile", err)
	}
	makeRequest := func(e *Engine, wantAllowed bool) Event {
		t.Helper()
		r := httptest.NewRequest("TRACE", "https://example.test/home?ref=private-marker", nil)
		r.Header.Set("User-Agent", "Launcher-Test/1.0")
		r.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		if allowedRequest(e, w, r, "lab", "site", "home") != wantAllowed || !wantAllowed && w.Code != 403 {
			t.Fatalf("status %d", w.Code)
		}
		history, _, _, _ := e.history.snapshot()
		return history[len(history)-1].event
	}
	detection := makeRequest(e, true)
	raw, _ := json.Marshal(detection)
	if detection.Action != "detected" || detection.Score != 5 || len(detection.Matches) != 1 || detection.Matches[0].ID != "crs-911100" || strings.Contains(string(raw), "private-marker") {
		t.Fatal(detection)
	}
	patch := Patch{"wafProfile": json.RawMessage(`"crs"`), "waf": json.RawMessage(`"block"`)}
	sample := &Sample{Address: "192.0.2.1", Method: "TRACE", Path: "/home", UserAgent: "Launcher-Test/1.0", Headers: map[string]string{"Accept": "text/html"}}
	preview, err := e.Edit("owner", Input{Action: "preview", Revision: view.Revision, Settings: patch, Sample: sample})
	if err != nil || preview.Decision != "WAF block" || preview.SampleScore != 5 {
		t.Fatalf("preview %s %d %v", preview.Decision, preview.SampleScore, err)
	}
	simulated, err := e.Simulate(SimulationInput{Settings: patch, Sample: sample})
	if err != nil || simulated.Result.Decision != preview.Decision || simulated.Result.Score != preview.SampleScore {
		t.Fatal(simulated.Result, err)
	}
	makeRequest(e, true)
	if _, err = e.Edit("owner", Input{Action: "save", Revision: view.Revision, Settings: patch}); err != nil {
		t.Fatal(err)
	}
	if got := makeRequest(e, false); got.Action != "blocked" || got.Score != 5 {
		t.Fatal(got)
	}
	if err = db.SavePolicy("owner", "*", "{}"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db = nil
	reopened, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	existing, err := New(reopened)
	if err != nil {
		t.Fatal(err)
	}
	if got := existing.lookup("lab", "site").WAFProfile; got != "curated" {
		t.Fatal("existing installation silently switched", got)
	}
}

func TestManagedDraftValidation(t *testing.T) {
	s := defaults()
	s.WAFProfile = "unknown"
	if _, err := compile(s); err == nil {
		t.Fatal("unknown profile accepted")
	}
	s.WAFProfile = "crs"
	s.WAF = "challenge"
	s.WAFExceptions = []WAFException{{ID: "checks", Methods: []string{"TRACE"}, Sources: []string{"192.0.2.1"}, RuleIDs: []string{"crs-911100"}}}
	p, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.1", "192.0.2.2"} {
		r := httptest.NewRequest("TRACE", "https://example.test/home", nil)
		r.Header.Set("User-Agent", "Launcher-Test/1.0")
		r.Header.Set("Accept", "text/html")
		out := p.evalWAF("TRACE", "/home", netip.MustParseAddr(address), r, nil, "", "")
		if out.challenge != (address == "192.0.2.2") || (len(out.exceptions) > 0) != (address == "192.0.2.1") {
			t.Fatal(out)
		}
	}
}

func TestManagedParanoiaAndHeaderTargets(t *testing.T) {
	for _, tc := range []struct {
		name             string
		level            int
		target           string
		wantMissingAgent bool
		wantNumericHost  bool
	}{
		{"baseline", 1, "", false, true},
		{"strict", 2, "", true, true},
		{"excluded host", 2, "host", true, false},
		{"unrelated target", 2, "Accept", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := defaults()
			s.WAFProfile = "crs"
			s.WAFParanoia = tc.level
			if tc.target != "" {
				s.WAFExceptions = []WAFException{{RuleIDs: []string{"crs-920350"}, Headers: []string{tc.target}}}
			}
			p, err := compile(s)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "https://192.0.2.3/home", nil)
			r.Header.Set("Accept", "text/html")
			got := p.evalWAF("GET", "/home", netip.MustParseAddr("192.0.2.1"), r, nil, "", "")
			found := map[string]bool{}
			for _, m := range got.matches {
				found[m.ID] = true
			}
			if found["crs-920320"] != tc.wantMissingAgent || found["crs-920350"] != tc.wantNumericHost {
				t.Fatal(got)
			}
		})
	}
}

func TestManagedAndCustomThreshold(t *testing.T) {
	s := defaults()
	s.WAFProfile = "crs"
	s.WAF = "block"
	s.Threshold = 7
	s.Rules = []string{"local-check:2:^/status$"}
	p, err := compile(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path  string
		score int
		block bool
	}{{"/home", 5, false}, {"/status", 7, true}} {
		r := httptest.NewRequest("TRACE", "https://example.test"+tc.path, nil)
		r.Header.Set("User-Agent", "Launcher-Test/1.0")
		r.Header.Set("Accept", "text/html")
		got := p.evalWAF("TRACE", tc.path, netip.MustParseAddr("192.0.2.1"), r, nil, "", "")
		if got.score != tc.score || got.blocked != tc.block {
			t.Fatal(got)
		}
	}
}
