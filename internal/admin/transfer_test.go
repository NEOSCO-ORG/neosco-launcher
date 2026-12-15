package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestEnvironmentTransfer(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	check(err)
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab","stableOnly":true}`, owner, csrf, 201)
	token, secret, shared := rand.Text(), rand.Text(), rand.Text()
	check(s.db.SetSource("owner", "lab", "builds", "https://source.example.test", token))
	cfg := state.Config{Kind: "process", Path: "local-path", Parallel: true, Probe: "tcp", Args: []string{"{release}/start"}, Package: "release-test", Release: &state.Release{Source: "builds", Repository: "restricted"}}
	check(s.db.ConfigureApp("owner", "lab", "api", cfg, true))
	check(s.db.SetSecret("owner", "lab", "api", "APP_DB", secret, false))
	check(s.db.SaveShared("owner", state.SharedChange{Name: "API_KEY", Value: shared, Environments: []string{"lab"}}))
	check(s.db.GrantShared("owner", "lab", "api", "API_KEY", false))
	check(s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: "local-site", API: "https://old.example.test", SPA: true}, true))
	check(s.db.SetRoute("owner", state.Route{Environment: "lab", App: "site", Domain: "old.example.test", Alias: "portal", Default: true, Port: 8101}))
	check(s.db.SavePage("owner", state.PageKey{Scope: "lab/site", Status: 404}, state.Page{Template: "<h1>Missing</h1>"}))
	check(s.db.SavePolicy("owner", "lab/site", `{"paths":["prefix:/hidden"]}`))
	source := "environments/lab/export"
	dest := "environments/import"
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"dev","password":%q,"create":true,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	user, auth := signIn(t, s, "dev", pass, "")
	request(t, s, source, "", user, auth, 403)
	request(t, s, dest, "{}", user, auth, 403)
	data := request(t, s, source, "", owner, csrf, 200).Body.String()
	for _, forbidden := range []string{token, secret, shared, "example.test", "local-path", "local-site", "restricted", "release-test", "8101"} {
		if strings.Contains(data, forbidden) {
			t.Fatal("unsafe export")
		}
	}
	request(t, s, dest, data, owner, csrf, 409)
	var p state.Portable
	check(json.Unmarshal([]byte(data), &p))
	p.Key = "copy"
	p.Name = "Copy"
	serialize := func() string { data, err := json.Marshal(p); check(err); return string(data) }
	request(t, s, dest, strings.Replace(serialize(), `"kind":"process"`, `"kind":"process","path":"unsafe"`, 1), owner, csrf, 400)
	request(t, s, dest, strings.Replace(serialize(), "APP_DB", "PATH", 1), owner, csrf, 400)
	request(t, s, dest, strings.Replace(serialize(), "portal", "api", 1), owner, csrf, 409)
	request(t, s, dest, strings.Replace(serialize(), `"probe":"tcp"`, `"probe":"tcp","health":"/"`, 1), owner, csrf, 400)
	request(t, s, dest, strings.Replace(serialize(), `"probe":"tcp"`, `"probe":"unknown"`, 1), owner, csrf, 400)
	if len(p.Overrides) != 1 {
		t.Fatalf("expected one scoped override, got %d", len(p.Overrides))
	}
	request(t, s, dest, strings.Replace(serialize(), "prefix:/hidden", "invalid", 1), owner, csrf, 400)
	request(t, s, dest, strings.Replace(serialize(), `"404"`, `"123"`, 1), owner, csrf, 400)
	request(t, s, dest, serialize(), owner, csrf, 201)
	apps, err := s.db.Applications("copy")
	check(err)
	if len(apps) != 2 || apps[0].Port != 20032 || apps[1].Port != 0 || apps[0].Desired.Probe != "tcp" || !apps[0].Desired.Parallel || !apps[1].Desired.SPA {
		t.Fatal("invalid copy")
	}
	for _, app := range apps {
		if app.Active != nil || app.Desired.Path != "" || app.Desired.Release != nil || h.Change("owner", "copy", app.Key, "start") != hosting.ErrAction {
			t.Fatal("import unsafe to start")
		}
	}
	route := h.Route("copy", "site")
	if !route.Default || route.Alias != "portal" || route.Domain != "" || route.Port != 0 {
		t.Fatal("unexpected routing")
	}
	if err = s.db.CheckChannel("copy", "staging"); err != state.ErrChannel {
		t.Fatal("lost channel restriction")
	}
	missing, err := s.db.Missing("copy")
	check(err)
	if len(missing) != 3 {
		t.Fatal("wrong prerequisites")
	}
	check(s.db.SetSecret("owner", "copy", "api", "APP_DB", rand.Text(), false))
	check(s.db.SetSource("owner", "copy", "builds", "https://other.example.test", rand.Text()))
	missing, err = s.db.Missing("copy")
	check(err)
	if len(missing) != 1 || missing[0].Name != "API_KEY" {
		t.Fatal("wrong remaining prerequisites")
	}
}
