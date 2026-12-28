package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/telemetry"
)

func TestMetricsScopeAndRedaction(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer h.ClosePorts()
	s.WithHost(h)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"lab", "other"} {
		request(t, s, "environments", fmt.Sprintf(`{"key":%q,"name":%q}`, env, env), owner, csrf, 201)
		if err = h.Configure("owner", env, "site", state.Config{Kind: "static", Path: dir}, true); err != nil {
			t.Fatal(err)
		}
		if err = h.Change("owner", env, "site", "start"); err != nil {
			t.Fatal(err)
		}
	}
	marker := rand.Text()
	for _, path := range []string{"/lab/site/", "/lab/site/" + marker, "/other/site/"} {
		r := httptest.NewRequest("GET", "http://example.test"+path+"?q="+marker, nil)
		r.Header.Set("Authorization", "Bearer "+marker)
		r.Header.Set("Cookie", "key="+marker)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if err = h.Change("owner", "lab", "site", "hold"); err != nil {
		t.Fatal(err)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/lab/site/", nil))
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"reader","password":%q,"create":true,"roles":{"lab":"viewer"}}`, pass), owner, csrf, 204)
	viewer, auth := signIn(t, s, "reader", pass, "")
	res := request(t, s, "metrics", "", viewer, auth, 200)
	var snap metricsSnapshot
	if json.Unmarshal(res.Body.Bytes(), &snap) != nil || len(snap.Apps) != 1 || snap.Launcher != nil || strings.Contains(res.Body.String(), marker) {
		t.Fatal("scope")
	}
	a := snap.Apps[0]
	if a.Environment != "lab" || !a.Maintenance || a.Requests != 3 || a.ServerErrors != 1 || a.ClientErrors != 1 || a.InFlight != 0 || a.Seconds <= 0 {
		t.Fatal(a)
	}
	first, second := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	scrape := func(token string, want int) string {
		t.Helper()
		r := httptest.NewRequest("GET", "http://"+host+Base+"metrics", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Cookie", owner)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	enable := func(token string) string { return fmt.Sprintf(`{"action":"enable","token":%q}`, token) }
	scrape(first, 401)
	request(t, s, "metrics", enable(first), viewer, auth, 403)
	request(t, s, "metrics", enable("weak"), owner, csrf, 400)
	request(t, s, "metrics", enable(first), owner, csrf, 204)
	scrape("", 401)
	report := scrape(first, 200)
	if !strings.Contains(report, `neosco_application_http_requests_total{environment="lab",application="site"} 3`) || !strings.Contains(report, "neosco_launcher_heap_bytes") || strings.Contains(report, marker) || strings.Contains(report, dir) {
		t.Fatal("scrape content")
	}
	request(t, s, "metrics", enable(second), owner, csrf, 204)
	scrape(first, 401)
	scrape(second, 200)
	request(t, s, "metrics", `{"action":"disable"}`, owner, csrf, 204)
	scrape(second, 401)
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if strings.Contains(audit+report, first) || strings.Contains(audit+report, second) {
		t.Fatal("token disclosed")
	}
}

func TestSecOpsMetricsAndOTLPExport(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	if err = h.Configure("owner", "lab", "site", state.Config{Kind: "static", Path: dir}, true); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SavePolicy("owner", "*", `{"trusted":["127.0.0.1"]}`); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SavePolicy("owner", "lab/site", `{"waf":"block","banAfter":1,"banMinutes":5,"perMinute":2}`); err != nil {
		t.Fatal(err)
	}
	if err = h.Traffic.Reload(); err != nil {
		t.Fatal(err)
	}

	// Enable Prometheus scrape and configure OTLP collector to unreachable endpoint for overflow test.
	token := rand.Text() + rand.Text()
	request(t, s, "metrics", fmt.Sprintf(`{"action":"enable","token":%q}`, token), owner, csrf, 204)
	if err = h.Telemetry.Configure(s.db, "owner", &telemetry.Settings{
		Endpoint: "https://127.0.0.1:1",
		Level:    "error",
		Sample:   0,
	}); err != nil {
		t.Fatal(err)
	}

	sendReq := func(ip, rawURL string) int {
		r := httptest.NewRequest("GET", "http://example.test"+rawURL, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// 1. Allowed requests then rate-limit rejection for 192.0.2.10
	if got := sendReq("192.0.2.10", "/lab/site/"); got != 200 {
		t.Fatalf("expected 200, got %d", got)
	}
	if got := sendReq("192.0.2.10", "/lab/site/"); got != 200 {
		t.Fatalf("expected 200, got %d", got)
	}
	if got := sendReq("192.0.2.10", "/lab/site/?secret=leak-me"); got != 429 {
		t.Fatalf("expected 429 rate limit, got %d", got)
	}
	// 2. WAF block + auto-ban for 192.0.2.20
	if got := sendReq("192.0.2.20", "/lab/site/?q=%3Cscript%3E&secret=leak-me"); got != 403 {
		t.Fatalf("expected 403 WAF block, got %d", got)
	}

	// Scrape /metrics and check Prometheus SecOps counters and active bans gauge
	r := httptest.NewRequest("GET", "http://"+host+Base+"metrics", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("scrape failed: %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		`neosco_secops_decisions_total{environment="lab",application="site",action="allowed",stage="none"} 2`,
		`neosco_secops_decisions_total{environment="lab",application="site",action="blocked",stage="rate"} 1`,
		`neosco_secops_decisions_total{environment="lab",application="site",action="blocked",stage="waf"} 1`,
		`neosco_secops_waf_rule_matches_total{rule_id="script-element"} 1`,
		`neosco_secops_rate_limit_rejections_total{environment="lab",application="site"} 1`,
		`neosco_secops_active_bans{environment="lab",application="site"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"192.0.2.10", "192.0.2.20", "leak-me"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("forbidden data %q leaked in /metrics", forbidden)
		}
	}

	// Overflow test: >1,024 blocked requests while collector is unreachable never block Admit and increment Dropped.
	for range 1050 {
		if got := sendReq("192.0.2.20", "/lab/site/"); got != 403 {
			t.Fatalf("expected 403 temporary ban, got %d", got)
		}
	}
	if dropped := h.Telemetry.Status().Dropped; dropped == 0 {
		t.Fatal("expected telemetry.Status.Dropped > 0 on security log queue overflow")
	}
}
