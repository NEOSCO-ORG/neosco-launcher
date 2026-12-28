package traffic

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStageOrderAndPreview(t *testing.T) {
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
	if err = db.SavePolicy("owner", "*", `{"methods":["GET"],"deny":["192.0.2.1"]}`); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Action: "inspect", Environment: "lab", App: "site", Sample: &Sample{Method: "POST", Path: "/", Address: "192.0.2.1"}}
	view, err := e.Edit("owner", in)
	if err != nil || view.Decision != "address restriction" {
		t.Fatal(view, err)
	}
	in.Revision = view.Revision
	in.Action = "preview"
	in.Settings = Patch{"stages": json.RawMessage(`["method","rate","path","country","waf","address"]`)}
	preview, err := e.Edit("owner", in)
	if err != nil || preview.Decision != "method restriction" || preview.Warning == "" {
		t.Fatal(preview, err)
	}
	check := func(status int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = "192.0.2.1:1000"
		allowedRequest(e, w, r, "lab", "site", "")
		if w.Code != status {
			t.Fatal(w.Code, status)
		}
	}
	check(403)
	in.Action = "save"
	saved, err := e.Edit("owner", in)
	if err != nil {
		t.Fatal(err)
	}
	check(405)
	window := e.Events(state.Identity{Global: true}, "")
	if len(window.Events) != 2 || window.Events[1].Stage != "method" || window.Events[1].Source != "*" {
		t.Fatal(window)
	}
	in.Revision = saved.Revision
	for _, patch := range []string{`{"stages":[]}`, `{"stages":["method","rate","path","country","waf","method"]}`, `{"stages":["method","rate","path","country","waf","invalid"]}`, `{"alwaysAllow":["192.0.2.1"]}`} {
		in.Settings = nil
		if err = json.Unmarshal([]byte(patch), &in.Settings); err != nil {
			t.Fatal(err)
		}
		if _, err = e.Edit("owner", in); err != ErrPolicy {
			t.Fatal(patch, err)
		}
	}
	check(405)
}

func TestFixedGuardsAndExceptions(t *testing.T) {
	e := &Engine{layers: map[string]string{"*": `{"alwaysAllow":["192.0.2.1"],"deny":["192.0.2.0/24"],"bodyBytes":8,"methods":["GET"],"waf":"block","rules":["sample:8:fixture-marker"]}`}, cache: map[string]*policy{}}
	for _, tc := range []struct {
		addr   string
		length int64
		want   int
	}{{"192.0.2.1", 1, 200}, {"192.0.2.1", 10, 413}, {"192.0.2.2", 1, 403}} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/fixture-marker", nil)
		r.RemoteAddr = tc.addr + ":1234"
		r.ContentLength = tc.length
		allowedRequest(e, w, r, "lab", "site", "fixture-marker")
		if w.Code != tc.want {
			t.Fatal(tc, w.Code)
		}
	}
}

func TestEvalWAFCorazaInterruptSemantics(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	rule := `SecRule ARGS:q "@contains trigger" "id:40010,phase:2,deny,status:403,t:none"`

	cases := []struct {
		name            string
		settings        map[string]any
		wantBlocked     bool
		wantChallenge   bool
		wantInterrupted bool
		wantMatches     int
		wantExceptions  int
	}{
		{
			name:            "global block with surviving deny rule interrupts and blocks",
			settings:        map[string]any{"waf": "block", "secLangRules": []string{rule}},
			wantBlocked:     true,
			wantInterrupted: true,
			wantMatches:     1,
		},
		{
			name:            "global off with block override interrupts and blocks",
			settings:        map[string]any{"waf": "off", "ruleOverrides": map[string]string{"40010": "block"}, "secLangRules": []string{rule}},
			wantBlocked:     true,
			wantInterrupted: true,
			wantMatches:     1,
		},
		{
			name:            "global block with detect override does not interrupt or block",
			settings:        map[string]any{"waf": "block", "ruleOverrides": map[string]string{"40010": "detect"}, "secLangRules": []string{rule}},
			wantBlocked:     false,
			wantInterrupted: false,
			wantMatches:     1,
		},
		{
			name:            "global block with challenge override challenges without blocking",
			settings:        map[string]any{"waf": "block", "ruleOverrides": map[string]string{"40010": "challenge"}, "secLangRules": []string{rule}},
			wantBlocked:     false,
			wantChallenge:   true,
			wantInterrupted: false,
			wantMatches:     1,
		},
		{
			name: "global block with scoped exception clears interrupt and matches",
			settings: map[string]any{
				"waf":           "block",
				"wafExceptions": []map[string]any{{"id": "skip-q", "ruleIds": []string{"40010"}, "params": []string{"q"}}},
				"secLangRules":  []string{rule},
			},
			wantBlocked:     false,
			wantInterrupted: false,
			wantMatches:     0,
			wantExceptions:  1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.settings)
			if err != nil {
				t.Fatal(err)
			}
			settings, _, err := merge(defaults(), "*", string(raw))
			if err != nil {
				t.Fatalf("merge failed: %v", err)
			}
			p, err := compile(settings)
			if err != nil {
				t.Fatalf("compile failed: %v", err)
			}
			req := httptest.NewRequest("GET", "/app?q=trigger", nil)
			out := p.evalWAF("GET", "/app", ip, req, nil, "", "")
			if out.blocked != tc.wantBlocked || out.challenge != tc.wantChallenge || out.interrupted != tc.wantInterrupted || len(out.matches) != tc.wantMatches || len(out.exceptions) != tc.wantExceptions {
				t.Fatalf("got blocked=%v challenge=%v interrupted=%v matches=%d exceptions=%d; want blocked=%v challenge=%v interrupted=%v matches=%d exceptions=%d",
					out.blocked, out.challenge, out.interrupted, len(out.matches), len(out.exceptions),
					tc.wantBlocked, tc.wantChallenge, tc.wantInterrupted, tc.wantMatches, tc.wantExceptions)
			}
		})
	}
}
