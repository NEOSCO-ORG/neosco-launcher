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
