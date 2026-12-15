package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStaticSwitchAndBoundaries(t *testing.T) {
	root := t.TempDir()
	db, err := state.Open(filepath.Join(root, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Test"); err != nil {
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check := func(route, accept string, status int, part string) {
		t.Helper()
		r := httptest.NewRequest("GET", "http://example.test"+route, nil)
		r.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		host.ServeHTTP(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), part) {
			t.Fatalf("%s status %d", route, w.Code)
		}
	}
	makeSite := func(text string) state.Config {
		dir := t.TempDir()
		if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return state.Config{Kind: "static", Path: dir, SPA: true, API: "/lab/api/"}
	}
	one, two := makeSite("first"), makeSite("second")
	if err = host.Configure("owner", "lab", "site", one, true); err != nil {
		t.Fatal(err)
	}
	check("/lab/site/", "", 404, "")
	change := func(action string) {
		t.Helper()
		if err := host.Change("owner", "lab", "site", action); err != nil {
			t.Fatal(err)
		}
	}
	change("start")
	check("/lab/site/", "", 200, "first")
	check("/lab/site/reports/1", "text/html", 200, "first")
	check("/lab/site/missing.js", "text/html", 404, "")
	check("/lab/site/runtime-config.json", "", 200, "/lab/api/")
	for _, p := range []string{"/lab/site/../state/state.db", "/lab/site/.env", "/neosco-launcher/api/v1/session", "/lab/unknown/"} {
		check(p, "", 404, "")
	}
	if os.Symlink(filepath.Join(root, "state", "state.db"), filepath.Join(one.Path, "link")) == nil {
		check("/lab/site/link", "", 404, "")
	}
	if err = host.Configure("owner", "lab", "site", two, false); err != nil {
		t.Fatal(err)
	}
	check("/lab/site/", "", 200, "first")
	host, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check("/lab/site/", "", 200, "first")
	change("reload")
	check("/lab/site/", "", 200, "second")
	change("hold")
	check("/lab/site/", "application/json", 503, `"maintenance":true`)
	check("/lab/site/", "application/xml", 503, "<maintenance>")
	check("/lab/site/", "text/html", 503, "Maintenance")
	change("resume")
	change("stop")
	check("/lab/site/", "", 404, "")
}

func TestAliasesAndScopedFallback(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, env := range []string{"lab", "other"} {
		if _, err = db.CreateEnvironment("owner", env, env); err != nil {
			t.Fatal(err)
		}
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"lab", "other"} {
		dir := t.TempDir()
		if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!-- neosco-base -->"+env), 0600); err != nil {
			t.Fatal(err)
		}
		if err = host.Configure("owner", env, "site", state.Config{Kind: "static", Path: dir, SPA: true}, true); err != nil {
			t.Fatal(err)
		}
		if err = host.Change("owner", env, "site", "start"); err != nil {
			t.Fatal(err)
		}
	}
	route := func(env, app, alias, domain string, fallback bool, want error) {
		t.Helper()
		err := host.UpdateRoute("owner", state.Route{Environment: env, App: app, Alias: alias, Domain: domain, Default: fallback})
		if err != want {
			t.Fatal("unexpected route update", err)
		}
	}
	route("lab", "", "public", "lab.test", false, nil)
	route("lab", "site", "portal", "portal.test", false, nil)
	route("other", "", "public", "", false, state.ErrRoute)
	route("other", "site", "portal", "portal.test", false, state.ErrRoute)
	route("other", "site", "portal", "", false, nil)
	route("lab", "", "neosco-launcher", "", false, ErrConfiguration)
	if _, err = db.CreateEnvironment("owner", "public", "Duplicate"); err != state.ErrDuplicate {
		t.Fatal("alias not reserved")
	}
	check := func(url string, status int, part string) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://"+url, nil)
		r.Header.Set("Accept", "text/html")
		host.ServeHTTP(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), part) {
			t.Fatalf("route %s status %d", url, w.Code)
		}
	}
	check("example.test/lab/site/", 404, "")
	check("example.test/public/portal/", 200, "lab")
	check("example.test/public/portal/deep/page", 200, `<base href="/public/portal/">lab`)
	check("lab.test/portal/deep/page", 200, `<base href="/portal/">lab`)
	check("portal.test/deep/page", 200, `<base href="/">lab`)
	check("lab.test/portal/runtime-config.json", 200, `"basePath":"/portal/"`)
	check("portal.test/runtime-config.json", 200, `"basePath":"/"`)
	check("example.test/other/portal/", 200, "other")
	route("lab", "", "public", "lab.test", true, nil)
	route("lab", "site", "portal", "portal.test", true, nil)
	route("other", "", "other", "", true, state.ErrRoute)
	host, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check("example.test/inbox", 200, "lab")
	check("example.test/other/inbox", 404, "")
	check("lab.test/other/portal/", 200, "lab")
	check("unknown.test/public/portal/", 404, "")
	check("portal.test/neosco-launcher/api/v1/session", 404, "")
	if err = db.SavePolicy("owner", "lab/site", `{"paths":["prefix:/hidden"]}`); err != nil {
		t.Fatal(err)
	}
	host, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{"portal.test/hidden", "example.test/public/portal/hidden", "lab.test/portal/hidden", "example.test/hidden"} {
		check(url, 403, "")
	}
	check("example.test/other/portal/hidden", 200, "other")
}

func TestPublicPageRouting(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: dir}, true); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"*", "lab", "lab/site"} {
		for _, status := range []int{403, 404, 503} {
			if err = db.SavePage("owner", state.PageKey{Scope: scope, Status: status}, state.Page{Template: "<h1>" + scope + " {{status}}</h1>"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = db.SavePolicy("owner", "lab/site", `{"paths":["prefix:/blocked"]}`); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check := func(path, expected string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test"+path, nil))
		if !strings.Contains(w.Body.String(), "<h1>"+expected+"</h1>") {
			t.Fatal(path, w.Body.String())
		}
	}
	check("/unknown/", "* 404")
	check("/lab/unknown/", "lab 404")
	check("/lab/site/", "lab/site 404")
	if err = h.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}
	check("/lab/site/missing", "lab/site 404")
	check("/lab/site/blocked", "lab/site 403")
	if err = h.Change("owner", "lab", "site", "hold"); err != nil {
		t.Fatal(err)
	}
	check("/lab/site/", "lab/site 503")
}
