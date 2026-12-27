package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func gzipBytes(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := io.WriteString(zw, s); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func zlibBytes(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := io.WriteString(zw, s); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestInspectionAndReplay(t *testing.T) {
	gzipMarker := gzipBytes(t, `{"name":"fixture-marker"}`)
	gzipBenign := gzipBytes(t, `{"name":"benign"}`)
	deflateMarker := zlibBytes(t, `{"name":"fixture-marker"}`)
	gzipBomb := gzipBytes(t, strings.Repeat("a", inspectionLimit*4)+"fixture-marker")

	for _, tc := range []struct {
		mode, media, body, route, query string
		headers                         http.Header
		want                            string
		wantStatus                      int
	}{
		{"detect", "application/json", `{"name":"fixture-marker","secret":"private-value"}`, "submit", "", nil, "detected", 200},
		{"block", "text/plain", "fixture-marker", "submit", "", nil, "blocked", 403},
		{"block", "application/x-www-form-urlencoded", "label=fixture%2Dmarker", "submit", "", nil, "blocked", 403},
		// Malformed percent-escapes (%ZZ and trailing %) alongside valid encodings must still be inspected in both block and detect modes.
		{"block", "application/x-www-form-urlencoded", "_=%ZZ&q=%3Cscript%3E", "submit", "", nil, "blocked", 403},
		{"detect", "application/x-www-form-urlencoded", "_=%ZZ&q=%3Cscript%3E", "submit", "", nil, "detected", 200},
		{"block", "application/x-www-form-urlencoded", "q=union+select&_=%", "submit", "", nil, "blocked", 403},
		{"detect", "application/x-www-form-urlencoded", "q=union%20select&_=%", "submit", "", nil, "detected", 200},
		{"block", "text/plain", "benign", "submit", "_=%ZZ&q=union%20select&key=private-value", nil, "blocked", 403},
		{"detect", "text/plain", "benign", "submit", "_=%ZZ&q=union%20select&key=private-value", nil, "detected", 200},
		{"block", "text/plain", "benign", "submit", "q=%3Cscript%3E&key=private-value&_=%", nil, "blocked", 403},
		{"detect", "text/plain", "benign", "submit", "q=%3Cscript%3E&key=private-value&_=%", nil, "detected", 200},
		{"block", "application/octet-stream", "fixture-marker", "submit", "", nil, "allowed", 200},
		{"block", "multipart/form-data; boundary=example", "fixture-marker", "submit", "", nil, "allowed", 200},
		{"block", "text/plain", "fixture-marker", "skip", "", nil, "allowed", 200},
		{"off", "text/plain", "fixture-marker", "submit", "", nil, "allowed", 200},
		{"detect", "text/plain", strings.Repeat("a", inspectionLimit) + "fixture-marker", "submit", "", nil, "allowed", 200},
		// Spoofed Upgrade headers must not bypass WAF inspection.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Upgrade": {"test-marker"}}, "blocked", 403},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Upgrade": {"test-marker"}}, "detected", 200},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, "blocked", 403},
		// Content-Encoding: identity (including mixed case and multiple headers) must be inspected normally.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"identity"}}, "blocked", 403},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"IDENTITY"}}, "detected", 200},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"identity", " IDENTITY "}}, "blocked", 403},
		// Supported compressed encodings are decompressed within inspectionLimit and replayed intact.
		{"block", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "blocked", 403},
		{"detect", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"identity, GZIP"}}, "detected", 200},
		{"block", "application/json", gzipBenign, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "allowed", 200},
		{"block", "application/json", deflateMarker, "submit", "", http.Header{"Content-Encoding": {"deflate"}}, "blocked", 403},
		{"detect", "text/plain", gzipBomb, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "allowed", 200},
		// Unsupported, stacked, or corrupt Content-Encoding values fail closed in block mode and flag in detect mode.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "blocked", 415},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"x-custom"}}, "detected", 200},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "blocked", 415},
		{"block", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"gzip, gzip"}}, "blocked", 415},
	} {
		e := &Engine{layers: map[string]string{"*": `{"waf":"` + tc.mode + `","rules":["sample:5:fixture-marker"],"exclude":["/skip"]}`}, cache: map[string]*policy{}}
		query := tc.query
		if query == "" {
			query = "key=private-value"
		}
		r := httptest.NewRequest("POST", "/"+tc.route+"?"+query, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.media)
		for k, vals := range tc.headers {
			for _, v := range vals {
				r.Header.Add(k, v)
			}
		}
		r.Header.Set("Cookie", "private-cookie")
		r.Header.Set("Authorization", "private-auth")
		w := httptest.NewRecorder()
		allowed := allowedRequest(e, w, r, "lab", "site", tc.route)
		if allowed != (tc.want != "blocked") {
			t.Fatal("unexpected decision", tc.mode, tc.media, tc.headers)
		}
		if w.Code != tc.wantStatus {
			t.Fatalf("unexpected status for mode=%s media=%s headers=%v: got %d want %d", tc.mode, tc.media, tc.headers, w.Code, tc.wantStatus)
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

func TestWebSocketUpgradeAllowed(t *testing.T) {
	e := &Engine{layers: map[string]string{"*": `{"waf":"block","rules":["sample:5:fixture-marker"]}`}, cache: map[string]*policy{}}
	r := httptest.NewRequest("GET", "/ws", nil)
	r.Header.Set("Connection", "keep-alive, Upgrade")
	r.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	if !allowedRequest(e, w, r, "lab", "site", "ws") {
		t.Fatalf("legitimate WebSocket upgrade rejected with status %d", w.Code)
	}
	if w.Code != 200 {
		t.Fatalf("unexpected status %d", w.Code)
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
	for _, query := range []string{
		"_=%ZZ&q=union%20select",
		"q=union%20select&_=%",
		"q=union+select&_=%2",
		"_=%ZZ&item=%3Cscript%3E",
		"item=%%3Cscript%3E",
	} {
		if _, score = p.inspect("/", query, ""); score != 5 {
			t.Fatalf("malformed escape query %q: got score %d want 5", query, score)
		}
	}
	// Raw encoded patterns also match without double-counting when both raw and decoded match.
	rawPolicy, _ := resolve(map[string]string{"*": `{"rules":["raw-esc:4:%3Cscript%3E"]}`}, "", "")
	if matches, score = rawPolicy.inspect("/", "_=%ZZ&item=%3Cscript%3E", ""); score != 9 || len(matches) != 2 {
		t.Fatalf("expected raw and decoded matches without duplication, got matches=%v score=%d", matches, score)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{"", ""},
		{"plain", "plain"},
		{"a+b%20c", "a b c"},
		{"_=%ZZ&q=union%20select", "_=%ZZ&q=union select"},
		{"a=%2&b=%3Cscript%3E&c=%", "a=%2&b=<script>&c=%"},
		{"%%3Cscript%3E", "%<script>"},
	} {
		if got := tolerantQueryUnescape(tc.in); got != tc.want {
			t.Fatalf("tolerantQueryUnescape(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, raw := range []string{`{"threshold":0}`, `{"waf":"unknown"}`, `{"rules":["name:2:["]}`, `{"rules":["dup:2:x","dup:3:y"]}`, `{"exclude":["relative"]}`} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatal("invalid WAF rule accepted")
		}
	}
}

func TestSecLangSelectorsChainingTransformsAndActions(t *testing.T) {
	secRules := []string{
		// Chained header rule (User-Agent + X-Forwarded-Host) with lowercase transform
		`SecRule REQUEST_HEADERS:User-Agent "@contains exploitbot" "id:10010,phase:1,deny,status:403,t:none,t:lowercase,chain"`,
		`SecRule REQUEST_HEADERS:X-Forwarded-Host "@streq evil.example" "t:none,t:lowercase"`,
		// Cookie selector
		`SecRule REQUEST_COOKIES:role "@streq superadmin" "id:10011,phase:1,deny,status:403,t:none"`,
		// Method selector
		`SecRule REQUEST_METHOD "@streq TRACE" "id:10012,phase:1,deny,status:403,t:none"`,
		// Query ARGS with htmlEntityDecode transform
		`SecRule ARGS:q "@contains <img" "id:10013,phase:2,deny,status:403,t:none,t:htmlEntityDecode,t:lowercase"`,
		// JSON body selector
		`SecRule ARGS:json.role "@streq root" "id:10014,phase:2,deny,status:403,t:none"`,
		// XML body selector
		`SecRule XML:/* "@contains forbidden-xml" "id:10015,phase:2,deny,status:403,t:none"`,
		// Rule that can be disabled on /api/notes via ctl:ruleRemoveById
		`SecRule REQUEST_URI "@beginsWith /api/notes" "id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=941100"`,
		`SecRule ARGS:json.note "@contains trigger-941100" "id:941100,phase:2,deny,status:403,t:none"`,
		// Non-disruptive pass+log rule
		`SecRule REQUEST_HEADERS:X-Audit-Tag "@streq watch" "id:10020,phase:1,pass,log,t:none"`,
	}
	rawPolicy, err := json.Marshal(map[string]any{
		"waf":          "block",
		"secLangRules": secRules,
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		method     string
		target     string
		route      string
		media      string
		body       string
		headers    http.Header
		wantAllow  bool
		wantStatus int
		wantMatch  string
		wantAction string
	}{
		{
			name:       "chained headers match both",
			method:     "GET",
			target:     "/app",
			route:      "app",
			headers:    http.Header{"User-Agent": {"ExploitBot/1.0"}, "X-Forwarded-Host": {"EVIL.EXAMPLE"}},
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10010",
			wantAction: "deny",
		},
		{
			name:       "chained headers partial does not match",
			method:     "GET",
			target:     "/app",
			route:      "app",
			headers:    http.Header{"User-Agent": {"ExploitBot/1.0"}, "X-Forwarded-Host": {"safe.example"}},
			wantAllow:  true,
			wantStatus: 200,
		},
		{
			name:       "cookie match",
			method:     "GET",
			target:     "/app",
			route:      "app",
			headers:    http.Header{"Cookie": {"role=superadmin; theme=dark"}},
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10011",
			wantAction: "deny",
		},
		{
			name:       "method match",
			method:     "TRACE",
			target:     "/app",
			route:      "app",
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10012",
			wantAction: "deny",
		},
		{
			name:       "args htmlEntityDecode transform",
			method:     "GET",
			target:     "/search?q=%26lt%3BIMG",
			route:      "search",
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10013",
			wantAction: "deny",
		},
		{
			name:       "json body field match",
			method:     "POST",
			target:     "/api/users",
			route:      "api/users",
			media:      "application/json",
			body:       `{"role":"root","secret":"do-not-leak"}`,
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10014",
			wantAction: "deny",
		},
		{
			name:       "xml body match",
			method:     "POST",
			target:     "/api/xml",
			route:      "api/xml",
			media:      "application/xml",
			body:       `<note><text>forbidden-xml</text><secret>do-not-leak</secret></note>`,
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "10015",
			wantAction: "deny",
		},
		{
			name:       "ctl ruleRemoveById allows /api/notes",
			method:     "POST",
			target:     "/api/notes",
			route:      "api/notes",
			media:      "application/json",
			body:       `{"note":"trigger-941100"}`,
			wantAllow:  true,
			wantStatus: 200,
		},
		{
			name:       "rule 941100 still blocks /api/other",
			method:     "POST",
			target:     "/api/other",
			route:      "api/other",
			media:      "application/json",
			body:       `{"note":"trigger-941100"}`,
			wantAllow:  false,
			wantStatus: 403,
			wantMatch:  "941100",
			wantAction: "deny",
		},
		{
			name:       "pass log rule records match without blocking",
			method:     "GET",
			target:     "/app",
			route:      "app",
			headers:    http.Header{"X-Audit-Tag": {"watch"}},
			wantAllow:  true,
			wantStatus: 200,
			wantMatch:  "10020",
			wantAction: "log",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{layers: map[string]string{"*": string(rawPolicy)}, cache: map[string]*policy{}}
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			r := httptest.NewRequest(tc.method, tc.target, bodyReader)
			if tc.media != "" {
				r.Header.Set("Content-Type", tc.media)
			}
			for k, vals := range tc.headers {
				for _, v := range vals {
					r.Header.Add(k, v)
				}
			}
			w := httptest.NewRecorder()
			allowed := allowedRequest(e, w, r, "lab", "site", tc.route)
			if allowed != tc.wantAllow || w.Code != tc.wantStatus {
				t.Fatalf("got allowed=%v status=%d, want allowed=%v status=%d", allowed, w.Code, tc.wantAllow, tc.wantStatus)
			}
			if tc.body != "" {
				replayed, err := io.ReadAll(r.Body)
				if err != nil || string(replayed) != tc.body {
					t.Fatalf("body replay mismatch: got %q want %q", string(replayed), tc.body)
				}
			}
			view := e.Events(state.Identity{Global: true}, "")
			if len(view.Events) != 1 {
				t.Fatalf("expected 1 event, got %d", len(view.Events))
			}
			ev := view.Events[0]
			if tc.wantMatch != "" {
				found := false
				for _, m := range ev.Matches {
					if m.ID == tc.wantMatch && m.Action == tc.wantAction {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected match id=%s action=%s, got %+v", tc.wantMatch, tc.wantAction, ev.Matches)
				}
			}
			encoded, _ := json.Marshal(view)
			for _, sensitive := range []string{"do-not-leak", "superadmin", "ExploitBot", "EVIL.EXAMPLE", "forbidden-xml"} {
				if strings.Contains(string(encoded), sensitive) {
					t.Fatalf("event leaked sensitive value %q: %s", sensitive, string(encoded))
				}
			}
		})
	}
}

func TestSecLangValidationAndAllowlist(t *testing.T) {
	// 64 valid directives should compile.
	valid64 := make([]string, 64)
	for i := range valid64 {
		valid64[i] = `SecRule REQUEST_HEADERS:X-Test "@streq match" "id:` + strings.TrimSpace(strconv.Itoa(20000+i)) + `,phase:1,pass,log,t:none"`
	}
	raw64, _ := json.Marshal(map[string]any{"secLangRules": valid64})
	if _, _, err := merge(defaults(), "*", string(raw64)); err != nil {
		t.Fatalf("64 valid directives rejected: %v", err)
	}

	// 65 directives must be rejected.
	invalid65 := append(append([]string(nil), valid64...), `SecRule REQUEST_HEADERS:X-Test "@streq match" "id:20999,phase:1,pass,log,t:none"`)
	raw65, _ := json.Marshal(map[string]any{"secLangRules": invalid65})
	if _, _, err := merge(defaults(), "*", string(raw65)); err == nil || !errors.Is(err, ErrPolicy) {
		t.Fatalf("65 directives accepted: %v", err)
	}

	// SecRuleRemoveById and SecRuleUpdateTargetById are allowed.
	allowedDirectives, _ := json.Marshal(map[string]any{
		"secLangRules": []string{
			`SecRule REQUEST_HEADERS:X-Test "@streq a" "id:30001,phase:1,deny,t:none"`,
			`SecRuleUpdateTargetById 30001 "!REQUEST_HEADERS:X-Ignore"`,
			`SecRuleRemoveById 30001`,
		},
	})
	if _, _, err := merge(defaults(), "*", string(allowedDirectives)); err != nil {
		t.Fatalf("allowlisted directives rejected: %v", err)
	}

	// Forbidden directives, operators, actions, and syntax errors must be rejected.
	forbidden := []string{
		`Include /etc/passwd`,
		`SecRuleEngine On`,
		`SecAuditLog /tmp/audit.log`,
		`SecDataDir /tmp`,
		`SecAction "id:30010,phase:1,pass"`,
		`SecRule REQUEST_URI "@inspectFile /bin/true" "id:30011,phase:1,deny"`,
		`SecRule REQUEST_URI "@pmFromFile /etc/hosts" "id:30012,phase:1,deny"`,
		`SecRule REQUEST_URI "@ipMatchFromFile /etc/hosts" "id:30013,phase:1,deny"`,
		`SecRule REQUEST_URI "@streq /a" "id:30014,phase:1,pass,ctl:ruleEngine=On"`,
		`SecRule REQUEST_URI "@streq /a" "id:30015,phase:1,pass,ctl:auditEngine=On"`,
		`SecRule REQUEST_URI "@streq /a" "id:30016,phase:1,pass,exec:/bin/sh"`,
		`SecRule REQUEST_URI "@rx [" "id:30017,phase:1,deny"`,
		`SecRule INVALID_SYNTAX`,
		``,
	}
	for _, dir := range forbidden {
		payload, _ := json.Marshal(map[string]any{"secLangRules": []string{dir}})
		if _, _, err := merge(defaults(), "*", string(payload)); err == nil || !errors.Is(err, ErrPolicy) {
			t.Fatalf("forbidden/invalid directive %q was accepted: err=%v", dir, err)
		}
	}
}

func TestSecLangDetectModeIsolationAndNoBans(t *testing.T) {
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
	detectPolicy, _ := json.Marshal(map[string]any{
		"waf":          "detect",
		"banAfter":     1,
		"secLangRules": []string{`SecRule REQUEST_HEADERS:X-Exploit "@streq 1" "id:40001,phase:1,deny,status:403,t:none"`},
	})
	if err = db.SavePolicy("owner", "lab", string(detectPolicy)); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		r := httptest.NewRequest("GET", "/test", nil)
		r.RemoteAddr = "192.0.2.99:1234"
		r.Header.Set("X-Exploit", "1")
		w := httptest.NewRecorder()
		if !allowedRequest(e, w, r, "lab", "site", "test") || w.Code != 200 {
			t.Fatalf("detect mode blocked request: status=%d", w.Code)
		}
	}
	if active, _ := e.SecuritySignals(time.Now()); len(active) != 0 {
		t.Fatalf("detect mode issued bans: %+v", active)
	}
	view := e.Events(state.Identity{Global: true}, "")
	if len(view.Events) != 3 || view.Events[0].Action != "detected" {
		t.Fatalf("expected detected events in detect mode, got %+v", view.Events)
	}
}

func TestSecLangPreviewWeakerAndCorruptRecovery(t *testing.T) {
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
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}

	// Inspect and save global block policy with a SecLang rule.
	inspected, err := e.Edit("owner", Input{Action: "inspect"})
	if err != nil {
		t.Fatal(err)
	}
	baseSettings := Patch{
		"waf": json.RawMessage(`"block"`),
		"secLangRules": json.RawMessage(`[
			"SecRule ARGS:json.note \"@contains bad\" \"id:941100,phase:2,deny,status:403,t:none\""
		]`),
	}
	preview, err := e.Edit("owner", Input{
		Action:   "preview",
		Revision: inspected.Revision,
		Settings: baseSettings,
		Sample: &Sample{
			Address: "192.0.2.10",
			Method:  "POST",
			Path:    "/api/notes",
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    `{"note":"bad"}`,
		},
	})
	if err != nil || preview.Decision != "WAF block" || len(preview.Matches) != 1 || preview.Matches[0].ID != "941100" {
		t.Fatalf("unexpected preview result: view=%+v err=%v", preview, err)
	}
	if _, err = e.Edit("owner", Input{Action: "save", Revision: inspected.Revision, Settings: baseSettings}); err != nil {
		t.Fatal(err)
	}

	// Override on lab/one adding ctl:ruleRemoveById for /api/notes -> preview becomes allowed + weaker warning!
	appInspected, err := e.Edit("owner", Input{Action: "inspect", Environment: "lab", App: "one"})
	if err != nil {
		t.Fatal(err)
	}
	tunedSettings := Patch{
		"secLangRules": json.RawMessage(`[
			"SecRule REQUEST_URI \"@beginsWith /api/notes\" \"id:10001,phase:1,pass,nolog,ctl:ruleRemoveById=941100\"",
			"SecRule ARGS:json.note \"@contains bad\" \"id:941100,phase:2,deny,status:403,t:none\""
		]`),
	}
	tunedPreview, err := e.Edit("owner", Input{
		Action:      "preview",
		Environment: "lab",
		App:         "one",
		Revision:    appInspected.Revision,
		Settings:    tunedSettings,
		Sample: &Sample{
			Address: "192.0.2.10",
			Method:  "POST",
			Path:    "/api/notes",
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    `{"note":"bad"}`,
		},
	})
	if err != nil || tunedPreview.Decision != "allowed" || tunedPreview.Warning == "" {
		t.Fatalf("expected allowed + weaker warning for tuned preview, got view=%+v err=%v", tunedPreview, err)
	}

	// Corrupt stored SecLang policy must be isolated on startup without affecting sibling app.
	if err = db.SavePolicy("owner", "lab/one", `{"secLangRules":["Include /etc/passwd"]}`); err != nil {
		t.Fatal(err)
	}
	e, err = New(db)
	if err != nil {
		t.Fatalf("startup failed with corrupt SecLang policy: %v", err)
	}
	if !e.lookup("lab", "one").Invalid || e.lookup("lab", "two").Invalid {
		t.Fatalf("corrupt SecLang policy was not isolated")
	}
}
