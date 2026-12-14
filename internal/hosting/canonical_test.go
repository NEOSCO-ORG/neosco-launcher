package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestCanonicalDomainRouting(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must(err)
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("site"), 0600))
	must(db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: dir}, true))
	h, err := New(db, "example.test")
	must(err)
	must(h.Change("owner", "lab", "site", "start"))
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "public", Domain: "lab.test"}); err != nil {
		t.Fatal(err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test"}); err != nil {
		t.Fatal(err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Canonical: "redirect"}); err != ErrConfiguration {
		t.Fatal("canonical mode without domain accepted", err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test", Canonical: "invalid"}); err != ErrConfiguration {
		t.Fatal("invalid canonical mode accepted", err)
	}
	get := func(host, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://"+host+path, nil))
		return w
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "public", Domain: "lab.test", Canonical: "redirect"}); err != nil {
		t.Fatal(err)
	}
	w := get("example.test", "/public/portal/hello?x=1")
	if w.Code != 308 || w.Header().Get("Location") != "http://lab.test/portal/hello?x=1" {
		t.Fatal("environment redirect", w.Code, w.Header().Get("Location"))
	}
	w = get("example.test", "/public/portal")
	if w.Code != 308 || w.Header().Get("Location") != "http://lab.test/portal/" {
		t.Fatal("environment redirect trailing slash", w.Code, w.Header().Get("Location"))
	}
	if w = get("lab.test", "/portal/"); w.Code != 200 || w.Body.String() != "site" {
		t.Fatal("environment primary domain", w.Code, w.Body.String())
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test", Canonical: "redirect"}); err != nil {
		t.Fatal(err)
	}
	w = get("example.test", "/public/portal/hello?x=1")
	if w.Code != 308 || w.Header().Get("Location") != "http://portal.test/hello?x=1" {
		t.Fatal("application redirect", w.Code, w.Header().Get("Location"))
	}
	w = get("example.test", "/public/portal")
	if w.Code != 308 || w.Header().Get("Location") != "http://portal.test/" {
		t.Fatal("application redirect root", w.Code, w.Header().Get("Location"))
	}
	if w = get("portal.test", "/"); w.Code != 200 || w.Body.String() != "site" {
		t.Fatal("application primary domain", w.Code, w.Body.String())
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test", Canonical: "not-found"}); err != nil {
		t.Fatal(err)
	}
	if w = get("example.test", "/public/portal/hello"); w.Code != 404 {
		t.Fatal("application canonical 404", w.Code)
	}
	if w = get("portal.test", "/"); w.Code != 200 {
		t.Fatal("application primary domain after 404 mode", w.Code)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test"}); err != nil {
		t.Fatal(err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "public", Domain: "lab.test", Canonical: "not-found"}); err != nil {
		t.Fatal(err)
	}
	if w = get("example.test", "/public/portal/hello"); w.Code != 404 {
		t.Fatal("environment canonical 404", w.Code)
	}
	if w = get("lab.test", "/portal/"); w.Code != 200 {
		t.Fatal("environment primary domain after 404 mode", w.Code)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "portal", Domain: "portal.test", Default: true}); err != nil {
		t.Fatal(err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "public", Domain: "lab.test", Canonical: "redirect"}); err != nil {
		t.Fatal(err)
	}
	w = get("example.test", "/public/hello")
	if w.Code != 308 || w.Header().Get("Location") != "http://lab.test/portal/hello" {
		t.Fatal("environment default app redirect", w.Code, w.Header().Get("Location"))
	}
	if w = get("lab.test", "/portal/"); w.Code != 200 || w.Body.String() != "site" {
		t.Fatal("environment default app primary domain", w.Code, w.Body.String())
	}
}
