package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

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
