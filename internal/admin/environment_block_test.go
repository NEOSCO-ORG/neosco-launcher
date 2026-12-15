package admin

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMoveEnvironmentBlockAPI(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	request(t, s, "environments", `{"name":"Other","key":"other"}`, owner, csrf, 201)
	request(t, s, "environments", `{"name":"Extra","key":"extra"}`, owner, csrf, 201)
	if err = s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "process", Path: "/srv/site", Health: "/"}, true); err != nil {
		t.Fatal(err)
	}
	base := "environments/lab/block"
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	request(t, s, base, `{"port":20064}`, editor, editorCSRF, 403)
	for _, body := range []string{`{"port":20000}`, `{"port":20015}`, `{"port":20017}`, `{"port":30000}`} {
		request(t, s, base, body, owner, csrf, 409)
	}
	request(t, s, base, `{"port":20016,"extra":true}`, owner, csrf, 400)
	request(t, s, base, `{"port":20032}`, owner, csrf, 409)
	request(t, s, base, `{"port":20064}`, owner, csrf, 204)
	envs, err := s.db.Environments()
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range envs {
		if env.Key == "lab" && env.Port != 20064 {
			t.Fatal("port block not moved", env)
		}
	}
	apps, err := s.db.Applications("lab")
	if err != nil || len(apps) != 1 || apps[0].Port != 20064 {
		t.Fatal("existing app port was not reserved in the new block", apps, err)
	}
	overview := request(t, s, "overview", "", owner, csrf, 200).Body.String()
	if !strings.Contains(overview, "20064") {
		t.Fatal("overview missing new block", overview)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"environment.move"`) || !strings.Contains(audit, `"target":"lab/20064"`) {
		t.Fatal("block move not audited", audit)
	}
	request(t, s, "environments/missing/block", `{"port":20064}`, owner, csrf, 404)
}
