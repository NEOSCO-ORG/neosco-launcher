package admin

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestArtifactRetentionAPI(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	if err = s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	base := "environments/lab/apps/site/retention"
	request(t, s, base, `{"retain":0}`, owner, csrf, 400)
	request(t, s, base, `{"retain":51}`, owner, csrf, 400)
	request(t, s, "environments/lab/apps/missing/retention", `{"retain":2}`, owner, csrf, 404)
	request(t, s, base, `{"retain":5}`, owner, csrf, 204)
	apps, err := s.db.Applications("lab")
	if err != nil || len(apps) != 1 || apps[0].RetainArtifacts != 5 {
		t.Fatal("retention not saved", apps, err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"application.retention"`) || !strings.Contains(audit, `"target":"lab/site"`) {
		t.Fatal("retention change not audited", audit)
	}
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, base, `{"retain":2}`, editor, editorCSRF, 403)
}
