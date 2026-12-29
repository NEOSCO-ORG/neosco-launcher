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

func TestSecOpsBotSignalAndRateChallengeMetrics(t *testing.T) {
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
	if err = s.db.SavePolicy("owner", "lab/site", `{
		"botMode":"challenge",
		"rateRules":[{"id":"rl-chal","pathPrefix":"/","rate":1,"burst":1,"windowSeconds":60,"keyBy":"ip","action":"challenge"}]
	}`); err != nil {
		t.Fatal(err)
	}
	if err = h.Traffic.Reload(); err != nil {
		t.Fatal(err)
	}

	token := rand.Text() + rand.Text()
	request(t, s, "metrics", fmt.Sprintf(`{"action":"enable","token":%q}`, token), owner, csrf, 204)

	// 1. Trigger bot challenge with headless UA (matches bot-headless-ua).
	botReq := httptest.NewRequest("GET", "http://example.test/lab/site/", nil)
	botReq.RemoteAddr = "127.0.0.1:50000"
	botReq.Header.Set("X-Forwarded-For", "192.0.2.30")
	botReq.Header.Set("User-Agent", "HeadlessChrome/120.0.0.0")
	botReq.Header.Set("Accept", "text/html")
	botW := httptest.NewRecorder()
	h.ServeHTTP(botW, botReq)
	if botW.Code != 429 {
		t.Fatalf("expected 429 bot challenge, got %d", botW.Code)
	}

	// 2. Trigger rate challenge with normal browser headers (burst=1).
	for i := range 2 {
		r := httptest.NewRequest("GET", "http://example.test/lab/site/", nil)
		r.RemoteAddr = "127.0.0.1:50001"
		r.Header.Set("X-Forwarded-For", "192.0.2.31")
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		r.Header.Set("Accept-Language", "en-US,en;q=0.9")
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Site", "none")
		r.Header.Set("Sec-Ch-Ua", `"Chromium";v="124"`)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i == 0 && w.Code != 200 {
			t.Fatalf("expected 200 on first browser request, got %d", w.Code)
		}
		if i == 1 && w.Code != 429 {
			t.Fatalf("expected 429 rate challenge on second browser request, got %d", w.Code)
		}
	}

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
		`neosco_secops_decisions_total{environment="lab",application="site",action="challenged",stage="bot"} 1`,
		`neosco_secops_decisions_total{environment="lab",application="site",action="challenged",stage="rate"} 1`,
		`neosco_secops_bot_signal_matches_total{signal_id="bot-headless-ua"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, `neosco_secops_rate_limit_rejections_total`) {
		t.Fatalf("rate challenge must not increment neosco_secops_rate_limit_rejections_total:\n%s", body)
	}
	if strings.Contains(body, `neosco_secops_waf_rule_matches_total{rule_id="bot-`) {
		t.Fatalf("bot signals must not appear in neosco_secops_waf_rule_matches_total:\n%s", body)
	}
}

func TestProxyMetricsExport(t *testing.T) {
	var data metricsSnapshot
	if err := json.Unmarshal([]byte(`{"launcher":{},"apps":[{"environment":"lab","app":"api","upstreamNew":2,"upstreamReused":6,"upstreamFirstBytes":7,"upstreamFirstByteSeconds":0.125}]}`), &data); err != nil {
		t.Fatal(err)
	}
	var report strings.Builder
	data.write(&report)
	for name, value := range map[string]string{
		"upstream_connections_new_total":    "2",
		"upstream_connections_reused_total": "6",
		"upstream_first_bytes_total":        "7",
		"upstream_first_byte_seconds_total": "0.125",
	} {
		metric := "neosco_application_" + name
		want := "# TYPE " + metric + " counter\n" + metric + `{environment="lab",application="api"} ` + value + "\n"
		if !strings.Contains(report.String(), want) {
			t.Fatalf("missing counter %q in %s", want, report.String())
		}
	}
}
