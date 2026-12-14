package traffic

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestInspectionAndReplay(t *testing.T) {
	for _, tc := range []struct {
		mode, media, body, route string
		want                     string
	}{
		{"detect", "application/json", `{"name":"fixture-marker","secret":"private-value"}`, "submit", "detected"},
		{"block", "text/plain", "fixture-marker", "submit", "blocked"},
		{"block", "application/x-www-form-urlencoded", "label=fixture%2Dmarker", "submit", "blocked"},
		{"block", "application/octet-stream", "fixture-marker", "submit", "allowed"},
		{"block", "multipart/form-data; boundary=example", "fixture-marker", "submit", "allowed"},
		{"block", "text/plain", "fixture-marker", "skip", "allowed"},
		{"off", "text/plain", "fixture-marker", "submit", "allowed"},
		{"detect", "text/plain", strings.Repeat("a", inspectionLimit) + "fixture-marker", "submit", "allowed"},
	} {
		e := &Engine{layers: map[string]string{"*": `{"waf":"` + tc.mode + `","rules":["sample:5:fixture-marker"],"exclude":["/skip"]}`}, cache: map[string]*policy{}}
		r := httptest.NewRequest("POST", "/"+tc.route+"?key=private-value", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set("Cookie", "private-cookie")
		r.Header.Set("Authorization", "private-auth")
		w := httptest.NewRecorder()
		allowed := allowedRequest(e, w, r, "lab", "site", tc.route)
		if allowed != (tc.want != "blocked") {
			t.Fatal("unexpected decision", tc.mode, tc.media)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil || string(raw) != tc.body {
			t.Fatal("request changed")
		}
		view := e.Events(state.Identity{Global: true}, "")
		if len(view.Events) != 1 || view.Events[0].Action != tc.want {
			t.Fatal(view)
		}
		data, _ := json.Marshal(view)
		if strings.Contains(string(data), "private-") || strings.Contains(string(data), "fixture-marker") {
			t.Fatal("sensitive data in event")
		}
	}
}
func TestEventIsolationAndCursors(t *testing.T) {
	e := &Engine{}
	ip := netip.MustParseAddr("192.0.2.1")
	when := time.Now()
	signal := Event{Environment: "lab", App: "one", Action: "detected"}
	e.history.record(signal, ip, when)
	e.history.record(Event{Environment: "other", App: "two", Action: "blocked"}, ip, when)
	user := state.Identity{Roles: map[string]string{"lab": "operator"}}
	view := e.Events(user, "")
	if !view.Reset || len(view.Events) != 1 || view.Counts["blocked"] != 0 || view.Events[0].Address != "" || view.Events[0].Client == "" {
		t.Fatal(view)
	}
	if again := e.Events(user, view.Cursor); again.Reset || len(again.Events) != 0 {
		t.Fatal("duplicate replay")
	}
	e.history.record(signal, ip, when.Add(24*time.Hour))
	next := e.Events(user, view.Cursor)
	if len(next.Events) != 1 || next.Events[0].Client == view.Events[0].Client {
		t.Fatal("rotation")
	}
	user.Roles["lab"] = "viewer"
	if summary := e.Events(user, ""); len(summary.Events) != 0 || summary.Counts["detected"] != 2 {
		t.Fatal("viewer scope")
	}
	user.Roles["lab"] = "admin"
	for range capacity + 1 {
		e.history.record(signal, ip, when)
	}
	replay := e.Events(user, next.Cursor)
	if !replay.Reset || len(replay.Events) != capacity || replay.Events[0].Address != ip.String() {
		t.Fatal("bounded history")
	}
}
func TestScoringAndValidation(t *testing.T) {
	p, view := resolve(map[string]string{"*": `{"rules":["marker:2:example"]}`}, "", "")
	matches, score := p.inspect("/example", "item=example", "example")
	if view.Invalid || len(matches) != 1 || score != 2 {
		t.Fatal("duplicate contribution")
	}
	if _, score = p.inspect("/", "item=%3Cscript%3E", ""); score != 5 {
		t.Fatal("encoded match")
	}
	for _, raw := range []string{`{"threshold":0}`, `{"waf":"unknown"}`, `{"rules":["name:2:["]}`, `{"rules":["dup:2:x","dup:3:y"]}`, `{"exclude":["relative"]}`} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatal("invalid WAF rule accepted")
		}
	}
}
