package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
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
