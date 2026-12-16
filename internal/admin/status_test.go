package admin

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPublicStatusAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "status", "", "", "", 401)
	w := request(t, s, "status", "", owner, csrf, 200)
	var view state.StatusView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.Enabled || view.Title != "Service status" || view.Environments == nil || len(view.Environments) != 0 {
		t.Fatal("default status view", w.Body.String(), err)
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	if err := s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.db.SaveDatabase("owner", "lab", state.Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	w = request(t, s, "status", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Environments) != 1 || view.Environments[0].Key != "lab" || len(view.Environments[0].Apps) != 1 || view.Environments[0].Apps[0].Key != "site" || view.Environments[0].Visible || view.Environments[0].Apps[0].Visible {
		t.Fatal("status inventory", w.Body.String(), err)
	}
	for _, body := range []string{
		`{"title":"Title","labels":{"lab/site":"Name
second"}}`,
		`{"title":"Title","labels":{"lab/missing":"Missing"}}`,
		`{"enabled":true,"title":"","environments":[],"applications":[]}`,
		`{"enabled":true,"title":"` + strings.Repeat("x", 81) + `","environments":[],"applications":[]}`,
		`{"enabled":true,"title":"Status","environments":["missing"],"applications":[]}`,
		`{"enabled":true,"title":"Status","environments":["lab"],"applications":["lab/store"]}`,
		`{"enabled":true,"title":"Status","environments":["lab"],"applications":[],"extra":true}`,
	} {
		request(t, s, "status", body, owner, csrf, 400)
	}
	request(t, s, "status", `{"enabled":true,"title":"Service status","environments":["lab"],"applications":["lab/site"]}`, owner, csrf, 204)
	w = request(t, s, "status", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || !view.Enabled || view.Title != "Service status" || !view.Environments[0].Visible || !view.Environments[0].Apps[0].Visible {
		t.Fatal("saved status view", w.Body.String(), err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	for _, action := range []string{"status.configure", "status.environment", "status.application"} {
		if !strings.Contains(audit, `"action":"`+action+`"`) {
			t.Fatal("status change not audited", action)
		}
	}
	pass := rand.Text()
	request(t, s, "users", `{"create":true,"username":"editor","password":"`+pass+`","roles":{"lab":"admin"}}`, owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, "status", "", editor, editorCSRF, 403)
	request(t, s, "status", `{"enabled":false,"title":"Hidden","environments":[],"applications":[]}`, editor, editorCSRF, 403)
}
