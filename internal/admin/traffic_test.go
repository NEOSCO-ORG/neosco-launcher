package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

func TestPolicyAuthorization(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	if err := s.db.SavePolicy("owner", "*", "corrupt"); err != nil {
		t.Fatal(err)
	}
	host, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(host)
	countries := request(t, s, "traffic/countries", "{}", owner, csrf, 200)
	var status traffic.CountryStatus
	if json.Unmarshal(countries.Body.Bytes(), &status) != nil || status.Failed || status.Networks != 0 {
		t.Fatal("country refresh response", countries.Body.String())
	}
	bots := request(t, s, "traffic/bots", "{}", owner, csrf, 200)
	var botStatus traffic.BotFeedStatus
	if json.Unmarshal(bots.Body.Bytes(), &botStatus) != nil || botStatus.Failed || botStatus.Networks != 0 {
		t.Fatal("bot feed refresh response", bots.Body.String())
	}
	wafRes := request(t, s, "traffic/waf-bundle", "{}", owner, csrf, 200)
	var wafStatus traffic.WAFBundleStatus
	if json.Unmarshal(wafRes.Body.Bytes(), &wafStatus) != nil || wafStatus.Failed || wafStatus.Source != "embedded" || wafStatus.Rules == 0 {
		t.Fatal("waf bundle refresh response", wafRes.Body.String())
	}
	var view traffic.View
	inspect := `{"action":"inspect"}`
	body := request(t, s, "traffic", inspect, owner, csrf, 200)
	if json.Unmarshal(body.Body.Bytes(), &view) != nil || !view.Invalid {
		t.Fatal("missing diagnostic")
	}
	request(t, s, "traffic", fmt.Sprintf(`{"action":"save","settings":{},"revision":%q}`, view.Revision), owner, csrf, 200)
	for _, role := range []string{"admin", "operator", "viewer"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, token := signIn(t, s, role, pass, "")
		request(t, s, "traffic/analytics?environment=other", "", user, token, 403)
		request(t, s, "traffic/analytics?environment=lab", "", user, token, 200)
		request(t, s, "traffic/countries", "{}", user, token, 403)
		request(t, s, "traffic/bots", "{}", user, token, 403)
		request(t, s, "traffic/waf-bundle", "{}", user, token, 403)
		request(t, s, "traffic", inspect, user, token, 403)
		request(t, s, "traffic", `{"action":"inspect","environment":"other"}`, user, token, 403)
		want := 403
		if role == "admin" {
			want = 200
		}
		res := request(t, s, "traffic", `{"action":"inspect","environment":"lab"}`, user, token, want)
		request(t, s, "error-pages", `{"action":"inspect","status":404}`, user, token, 403)
		request(t, s, "error-pages", `{"action":"inspect","status":404,"environment":"other"}`, user, token, 403)
		page := request(t, s, "error-pages", `{"action":"inspect","status":404,"environment":"lab"}`, user, token, want)
		if want == 200 {
			var p traffic.PageView
			if json.Unmarshal(page.Body.Bytes(), &p) != nil || p.Revision == "" {
				t.Fatal("missing page")
			}
			change := func(settings string, code int) {
				request(t, s, "error-pages", fmt.Sprintf(`{"action":"save","status":404,"environment":"lab","revision":%q,"settings":%s}`, p.Revision, settings), user, token, code)
			}
			change(`{"intercept":true}`, 400)
			change(`{"template":"<script>"}`, 400)
			change(`{"template":"Custom {{status}}"}`, 200)
			change(`{"template":"Outdated"}`, 409)
			if json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Invalid {
				t.Fatal("invalid after repair")
			}
			request(t, s, "traffic", fmt.Sprintf(`{"action":"save","environment":"lab","revision":%q,"settings":{"deny":["0.0.0.0/0"]}}`, view.Revision), user, token, 200)
			request(t, s, "overview", "", user, token, 200)
		}
	}
}

func TestPageSizeAfterDecoding(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	res := request(t, s, "error-pages", `{"action":"inspect","status":404}`, owner, csrf, 200)
	var page traffic.PageView
	if json.Unmarshal(res.Body.Bytes(), &page) != nil {
		t.Fatal("page")
	}
	send := func(content string, want int) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"action": "preview", "status": 404, "settings": map[string]string{"template": content}, "revision": page.Revision})
		if err != nil {
			t.Fatal(err)
		}
		request(t, s, "error-pages", string(raw), owner, csrf, want)
	}
	send(strings.Repeat("&", 8192), 200)
	send(strings.Repeat("é", 4096), 200)
	send(strings.Repeat("é", 4096)+"x", 400)
	request(t, s, "traffic", strings.Repeat(" ", 8192)+`{"action":"inspect"}`, owner, csrf, 400)
}

func TestTrafficSimulateEndpoint(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)

	// Missing CSRF token is rejected.
	request(t, s, "traffic/simulate", `{"sample":{"address":"192.0.2.10","method":"GET","path":"/"}}`, owner, "", 403)

	// Non-admin role on environment is denied; environment admin is allowed for their scope only.
	for _, role := range []string{"admin", "operator", "viewer"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, token := signIn(t, s, role, pass, "")
		request(t, s, "traffic/simulate", `{"sample":{"address":"192.0.2.10","method":"GET","path":"/"}}`, user, token, 403)
		want := 403
		if role == "admin" {
			want = 200
		}
		request(t, s, "traffic/simulate", `{"environment":"lab","sample":{"address":"192.0.2.10","method":"GET","path":"/"}}`, user, token, want)
	}

	// Missing scope returns 404.
	request(t, s, "traffic/simulate", `{"environment":"missing","sample":{"address":"192.0.2.10","method":"GET","path":"/"}}`, owner, csrf, 404)

	// Bounded 128 KiB body succeeds and triggers WAF rule in draft settings.
	largeBody := strings.Repeat("a", (128<<10)-16) + "<script>x</script>"
	largeBody = largeBody[:128<<10]
	payload, err := json.Marshal(traffic.SimulationInput{
		Environment: "lab",
		Settings: traffic.Patch{
			"waf": json.RawMessage(`"block"`),
		},
		Sample: &traffic.Sample{
			Address:     "192.0.2.10",
			Method:      "POST",
			Path:        "/submit",
			Query:       "q=union+select+1",
			ContentType: "text/plain",
			Headers:     map[string]string{"X-Custom": "1"},
			Cookies:     map[string]string{"sid": "synthetic"},
			Body:        largeBody,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeEvents := s.events.next
	res := request(t, s, "traffic/simulate", string(payload), owner, csrf, 200)
	if s.events.next != beforeEvents {
		t.Fatalf("read-only traffic/simulate published an SSE event (before=%d, after=%d)", beforeEvents, s.events.next)
	}
	var report traffic.SimulationReport
	if err = json.Unmarshal(res.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Result.Decision != "WAF block" || report.Result.Stage != "waf" || len(report.Stages) == 0 {
		t.Fatalf("unexpected simulation report: %+v", report)
	}

	// User-Agent flows through /traffic/simulate into bot stage evaluation.
	botPayload, err := json.Marshal(traffic.SimulationInput{
		Environment: "lab",
		Settings: traffic.Patch{
			"botMode":      json.RawMessage(`"block"`),
			"botThreshold": json.RawMessage(`50`),
		},
		Sample: &traffic.Sample{
			Address:   "192.0.2.10",
			Method:    "GET",
			Path:      "/",
			UserAgent: "curl/8.5.0",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	botRes := request(t, s, "traffic/simulate", string(botPayload), owner, csrf, 200)
	var botReport traffic.SimulationReport
	if err = json.Unmarshal(botRes.Body.Bytes(), &botReport); err != nil {
		t.Fatal(err)
	}
	if botReport.Result.Decision != "bot block" || botReport.Result.Stage != "bot" || botReport.Result.Score < 50 {
		t.Fatalf("expected bot block from userAgent simulation, got %+v", botReport.Result)
	}

	// Body exceeding 128 KiB returns 400.
	oversized, err := json.Marshal(traffic.SimulationInput{
		Environment: "lab",
		Sample: &traffic.Sample{
			Address: "192.0.2.10",
			Method:  "POST",
			Path:    "/submit",
			Body:    strings.Repeat("b", (128<<10)+1),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request(t, s, "traffic/simulate", string(oversized), owner, csrf, 400)
}

func TestTrafficAcknowledgmentsAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)

	opPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"op","password":%q,"create":true,"roles":{"lab":"operator"}}`, opPass), owner, csrf, 204)
	opCookie, opCSRF := signIn(t, s, "op", opPass, "")

	viewPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"viewer","password":%q,"create":true,"roles":{"lab":"viewer"}}`, viewPass), owner, csrf, 204)
	viewCookie, viewCSRF := signIn(t, s, "viewer", viewPass, "")

	// Viewer is denied GET and POST acknowledgments
	request(t, s, "traffic/acknowledgments", "", viewCookie, viewCSRF, 403)
	request(t, s, "traffic/acknowledgments", `{"environment":"lab","app":"site","rule":"active-uri","path":"/editor"}`, viewCookie, viewCSRF, 403)

	// Operator can acknowledge in lab, cannot acknowledge in other env, and cannot edit WAF policy
	request(t, s, "traffic", `{"action":"inspect","environment":"lab"}`, opCookie, opCSRF, 403)
	request(t, s, "traffic/acknowledgments", `{"environment":"other","app":"site","rule":"active-uri","path":"/editor"}`, opCookie, opCSRF, 403)
	request(t, s, "traffic/acknowledgments", `{"environment":"lab","app":"site","rule":"active-uri","path":"/editor?q=1"}`, opCookie, opCSRF, 400)

	res := request(t, s, "traffic/acknowledgments", `{"environment":"lab","app":"site","rule":"active-uri","path":"/editor/preview"}`, opCookie, opCSRF, 200)
	if !strings.Contains(res.Body.String(), `"actor":"op"`) {
		t.Fatalf("expected actor op, got %s", res.Body.String())
	}

	// Admin and operator both see it via GET
	listRes := request(t, s, "traffic/acknowledgments", "", owner, csrf, 200)
	if !strings.Contains(listRes.Body.String(), `"rule":"active-uri"`) {
		t.Fatalf("expected ack in list, got %s", listRes.Body.String())
	}

	// Operator can clear acknowledgment
	request(t, s, "traffic/acknowledgments", `{"action":"clear","environment":"lab","app":"site","rule":"active-uri","path":"/editor/preview"}`, opCookie, opCSRF, 204)
}

func TestTrafficRevisionsAndRollbackAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)

	// Non-admin roles (operator, viewer) and other-env admin cannot read revisions or roll back.
	opPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"op","password":%q,"create":true,"roles":{"lab":"operator"}}`, opPass), owner, csrf, 204)
	opCookie, opCSRF := signIn(t, s, "op", opPass, "")
	request(t, s, "traffic/revisions?environment=lab", "", opCookie, opCSRF, 403)
	request(t, s, "traffic/rollback", `{"action":"preview","environment":"lab","version":1,"revision":"abc"}`, opCookie, opCSRF, 403)

	envAdminPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"envadmin","password":%q,"create":true,"roles":{"lab":"admin"}}`, envAdminPass), owner, csrf, 204)
	envCookie, envCSRF := signIn(t, s, "envadmin", envAdminPass, "")
	// Environment admin cannot access global or another environment's revisions/rollback.
	request(t, s, "traffic/revisions", "", envCookie, envCSRF, 403)
	request(t, s, "traffic/revisions?environment=other", "", envCookie, envCSRF, 403)
	request(t, s, "traffic/rollback", `{"action":"preview","version":1,"revision":"abc"}`, envCookie, envCSRF, 403)

	// Save v1 then v2 on lab as envadmin.
	var v0 traffic.View
	res := request(t, s, "traffic", `{"action":"inspect","environment":"lab"}`, envCookie, envCSRF, 200)
	if err = json.Unmarshal(res.Body.Bytes(), &v0); err != nil {
		t.Fatal(err)
	}
	var v1 traffic.View
	res = request(t, s, "traffic", fmt.Sprintf(`{"action":"save","environment":"lab","revision":%q,"settings":{"waf":"detect","perMinute":120}}`, v0.Revision), envCookie, envCSRF, 200)
	if err = json.Unmarshal(res.Body.Bytes(), &v1); err != nil {
		t.Fatal(err)
	}
	var v2 traffic.View
	res = request(t, s, "traffic", fmt.Sprintf(`{"action":"save","environment":"lab","revision":%q,"settings":{"waf":"block","perMinute":30}}`, v1.Revision), envCookie, envCSRF, 200)
	if err = json.Unmarshal(res.Body.Bytes(), &v2); err != nil {
		t.Fatal(err)
	}

	// List revisions for lab.
	listRes := request(t, s, "traffic/revisions?environment=lab", "", envCookie, envCSRF, 200)
	var list traffic.RevisionList
	if err = json.Unmarshal(listRes.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Scope != "lab" || list.Revision != v2.Revision || len(list.Revisions) != 2 {
		t.Fatalf("unexpected revision list: %#v", list)
	}

	// Subscribe to SSE event hub to verify preview emits nothing and apply emits traffic+audit.
	sub, _, _, _ := s.events.subscribe(0, false)
	defer s.events.unsubscribe(sub)

	// Preview rollback v2 -> v1 warns about weaker protections.
	prevRes := request(t, s, "traffic/rollback", fmt.Sprintf(`{"action":"preview","environment":"lab","version":1,"revision":%q}`, v2.Revision), envCookie, envCSRF, 200)
	var prev traffic.RollbackView
	if err = json.Unmarshal(prevRes.Body.Bytes(), &prev); err != nil {
		t.Fatal(err)
	}
	if prev.View.Warning == "" || prev.View.Revision != v2.Revision || len(prev.Diff) != 2 {
		t.Fatalf("unexpected rollback preview: %#v", prev)
	}
	select {
	case ev := <-sub.ch:
		t.Fatalf("preview should not publish change event: %#v", ev)
	default:
	}

	// Stale revision returns HTTP 409.
	request(t, s, "traffic/rollback", fmt.Sprintf(`{"action":"apply","environment":"lab","version":1,"revision":%q}`, v1.Revision), envCookie, envCSRF, 409)

	// Apply rollback returns HTTP 200, creates v3, and publishes traffic + audit events.
	applyRes := request(t, s, "traffic/rollback", fmt.Sprintf(`{"action":"apply","environment":"lab","version":1,"revision":%q}`, v2.Revision), envCookie, envCSRF, 200)
	var applied traffic.RollbackView
	if err = json.Unmarshal(applyRes.Body.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	if applied.Applied == nil || applied.Applied.Version != 3 || applied.Applied.Action != "rollback" || applied.Applied.RestoredFrom != 1 {
		t.Fatalf("unexpected applied rollback: %#v", applied)
	}
	select {
	case ev := <-sub.ch:
		if ev.Env != "lab" || len(ev.Scopes) != 2 || ev.Scopes[0] != "traffic" || ev.Scopes[1] != "audit" {
			t.Fatalf("unexpected SSE event: %#v", ev)
		}
	default:
		t.Fatal("expected traffic and audit SSE event after rollback apply")
	}
}

func TestReloadWAFBundleSurfacesErrors(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	if err := s.db.SavePolicy("owner", "*", `{"disabledRules":["script-element"]}`); err != nil {
		t.Fatal(err)
	}
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	makeSigned := func(version, publishedAt, ruleID string, key ed25519.PrivateKey) []byte {
		t.Helper()
		raw, err := traffic.SignWAFBundle(traffic.WAFBundle{
			Schema:      1,
			Version:     version,
			PublishedAt: publishedAt,
			Categories:  []traffic.WAFCategory{{ID: "xss", Name: "XSS"}},
			Rules: []traffic.WAFRule{{
				ID:       ruleID,
				Category: "xss",
				Pattern:  `(?i)<\s*script`,
				Targets:  []string{"query"},
				Paranoia: 1,
				Score:    5,
			}},
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	basePublishedAt, err := time.Parse(time.RFC3339, h.Traffic.WAFStatus().PublishedAt)
	if err != nil {
		t.Fatalf("parse embedded WAF publishedAt: %v", err)
	}
	publishedAt := func(offset time.Duration) string {
		return basePublishedAt.Add(offset).UTC().Format(time.RFC3339)
	}

	validSigned := makeSigned("2026.12.10", publishedAt(24*time.Hour), "script-element", priv)
	rollbackSigned := makeSigned("2026.12.9", publishedAt(12*time.Hour), "script-element", priv)
	incompatibleSigned := makeSigned("2026.12.11", publishedAt(25*time.Hour), "removed-script-element", priv)
	wrongKeySigned := makeSigned("2026.12.12", publishedAt(26*time.Hour), "script-element", otherPriv)

	var body atomic.Value
	body.Store(validSigned)
	var status atomic.Int32
	status.Store(http.StatusOK)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write(body.Load().([]byte))
	}))
	defer srv.Close()

	if err := h.Traffic.ConfigureWAFBundle(srv.URL+"/bundle.json", []ed25519.PublicKey{pub}, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}

	// Valid refresh returns HTTP 200.
	okRes := request(t, s, "traffic/waf-bundle", "{}", owner, csrf, 200)
	var st traffic.WAFBundleStatus
	if err := json.Unmarshal(okRes.Body.Bytes(), &st); err != nil || st.Version != "2026.12.10" || st.Failed {
		t.Fatalf("unexpected 200 response: %s", okRes.Body.String())
	}

	cases := []struct {
		name        string
		upstream    int
		payload     []byte
		wantStatus  int
		wantCode    string
		wantMessage string
	}{
		{"rollback", http.StatusOK, rollbackSigned, 409, "waf_bundle_rollback", "older"},
		{"incompatible", http.StatusOK, incompatibleSigned, 409, "waf_bundle_incompatible", "*"},
		{"bad-signature", http.StatusOK, wrongKeySigned, 422, "waf_bundle", "signature"},
		{"upstream-failure", http.StatusInternalServerError, []byte("err"), 502, "waf_bundle", "unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status.Store(int32(tc.upstream))
			body.Store(tc.payload)
			res := request(t, s, "traffic/waf-bundle", "{}", owner, csrf, tc.wantStatus)
			var errResp struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if err := json.Unmarshal(res.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("invalid error json: %s", res.Body.String())
			}
			if errResp.Code != tc.wantCode || !strings.Contains(strings.ToLower(errResp.Message), tc.wantMessage) {
				t.Fatalf("unexpected error response: %+v", errResp)
			}
			if cur := h.Traffic.WAFStatus(); cur.Version != "2026.12.10" || !cur.Failed {
				t.Fatalf("active bundle changed on error: %+v", cur)
			}
		})
	}
}
