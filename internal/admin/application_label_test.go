package admin

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestApplicationLabelAPI(t *testing.T) {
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
	base := "environments/lab/apps/site/label"
	for _, body := range []string{
		fmt.Sprintf(`{"name":%q}`, strings.Repeat("x", 81)),
		`{"name":"line\nbreak"}`,
		`{"name":"ok","extra":true}`,
	} {
		request(t, s, base, body, owner, csrf, 400)
	}
	request(t, s, base, `{"name":" Public API "}`, owner, csrf, 204)
	apps := request(t, s, "environments/lab/apps", "", owner, csrf, 200).Body.String()
	if !strings.Contains(apps, `"displayName":"Public API"`) {
		t.Fatal("display name missing from listing", apps)
	}
	request(t, s, "environments/lab/apps/missing/label", `{"name":"Missing"}`, owner, csrf, 404)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, base, `{"name":"Denied"}`, editor, editorCSRF, 403)
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"application.label"`) || !strings.Contains(audit, `"target":"lab/site"`) {
		t.Fatal("display name change not audited", audit)
	}
	request(t, s, base, `{"name":""}`, owner, csrf, 204)
	apps = request(t, s, "environments/lab/apps", "", owner, csrf, 200).Body.String()
	if !strings.Contains(apps, `"displayName":""`) {
		t.Fatal("display name not cleared", apps)
	}
}
