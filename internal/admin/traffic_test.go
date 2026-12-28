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
