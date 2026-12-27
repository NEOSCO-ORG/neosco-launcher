package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func TestAdmitEnrichesEventAndMatchTargets(t *testing.T) {
	e := &Engine{
		layers: map[string]string{
			"*":       `{"trusted":["127.0.0.1"],"waf":"block","rules":["path-rule:5:forbidden-path","query-rule:5:forbidden-query","body-rule:5:forbidden-body"]}`,
			"lab/det": `{"waf":"detect"}`,
		},
		cache: map[string]*policy{},
	}
	e.countries.current.Store(&countryTable{
		networks: map[netip.Prefix]string{netip.MustParsePrefix("192.0.2.0/24"): "CA"},
		widths:   []int{24},
	})

	run := func(app, method, route, rawURL, body, encoding string) Event {
		t.Helper()
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, rawURL, strings.NewReader(body))
			r.Header.Set("Content-Type", "text/plain")
		} else {
			r = httptest.NewRequest(method, rawURL, nil)
		}
		if encoding != "" {
			r.Header.Set("Content-Encoding", encoding)
		}
		r.Host = "portal.example.test"
		r.RemoteAddr = "127.0.0.1:44321"
		r.Header.Set("X-Forwarded-For", "192.0.2.42")
		w := httptest.NewRecorder()
		_ = allowedRequest(e, w, r, "lab", app, route)
		view := e.Events(state.Identity{Global: true}, "")
		return view.Events[len(view.Events)-1]
	}

	// 1. Allowed request
	ev := run("app", "GET", "items/list", "http://portal.example.test/items/list?token=secret-query#frag", "", "")
	if ev.Action != "allowed" || ev.Method != "GET" || ev.Path != "/items/list" || ev.Host != "portal.example.test" || ev.Status != 200 || ev.Country != "CA" {
		t.Fatalf("unexpected allowed event: %+v", ev)
	}
	if strings.Contains(ev.Path, "secret-query") || strings.Contains(ev.Path, "frag") {
		t.Fatalf("query/fragment leaked into path: %q", ev.Path)
	}

	// 2. Detected request matching path
	ev = run("det", "GET", "forbidden-path", "http://portal.example.test/forbidden-path?secret=1", "", "")
	if ev.Action != "detected" || ev.Status != 200 || ev.Path != "/forbidden-path" || ev.Country != "CA" || len(ev.Matches) != 1 || ev.Matches[0].Target != "path" {
		t.Fatalf("unexpected path-detected event: %+v", ev)
	}

	// 3. Blocked request matching query
	ev = run("app", "POST", "search", "http://portal.example.test/search?q=forbidden-query", "", "")
	if ev.Action != "blocked" || ev.Status != 403 || ev.Method != "POST" || ev.Path != "/search" || len(ev.Matches) != 1 || ev.Matches[0].Target != "query" {
		t.Fatalf("unexpected query-blocked event: %+v", ev)
	}

	// 4. Blocked request matching body
	ev = run("app", "PUT", "submit", "http://portal.example.test/submit?safe=1", "payload forbidden-body here", "")
	if ev.Action != "blocked" || ev.Status != 403 || ev.Method != "PUT" || ev.Path != "/submit" || len(ev.Matches) != 1 || ev.Matches[0].Target != "body" {
		t.Fatalf("unexpected body-blocked event: %+v", ev)
	}

	// 5. Blocked request with unsupported encoding
	ev = run("app", "POST", "upload", "http://portal.example.test/upload", "raw-data", "br")
	if ev.Action != "blocked" || ev.Status != 415 || ev.Path != "/upload" || len(ev.Matches) != 1 || ev.Matches[0].ID != "unsupported-encoding" || ev.Matches[0].Target != "encoding" {
		t.Fatalf("unexpected encoding-blocked event: %+v", ev)
	}
}
