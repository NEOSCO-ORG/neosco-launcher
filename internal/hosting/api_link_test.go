package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestAPIApproval(t *testing.T) {
	h := new(Host)
	provider := state.Application{Environment: "lab", Key: "service", Desired: state.Config{Kind: "process", APIVersion: "v1"}}
	provider.Active = &provider.Desired
	site := state.Application{Environment: "lab", Key: "site", Desired: state.Config{Kind: "static"}}
	bind := func(r Approval, version string) error {
		copy := site
		return h.bindAPI(&copy, []state.Application{provider}, r, version, true)
	}
	local := Approval{APIApp: "service", API: "/v1"}
	for _, r := range []Approval{{}, {API: "https://example.test"}, {API: "https://example.test", ExternalAPIVersion: "v2"}, {APIApp: "unknown"}, {APIApp: "service", API: "/../x"}, {APIApp: "service", API: "/%2E"}, {APIApp: "service", API: "https://example.test"}} {
		if bind(r, "v1") == nil {
			t.Fatal("accepted", r)
		}
	}
	if bind(local, "v2") != ErrAPI || bind(local, "v1") != nil || bind(Approval{API: "https://example.test", ExternalAPIVersion: "v1"}, "v1") != nil {
		t.Fatal("version checks")
	}
	provider.Active = nil
	if bind(local, "v1") != ErrAPI {
		t.Fatal("manually stopped provider")
	}
	provider.Resume = &provider.Desired
	if bind(local, "v1") != nil {
		t.Fatal("provider awaiting environment resume")
	}
	provider.Resume = nil
	provider.Active = &provider.Desired
	provider.Environment = "other"
	if bind(local, "v1") != ErrAPI {
		t.Fatal("cross-environment target")
	}
	provider.Environment = "lab"
	provider.Desired.Probe = "process"
	if bind(local, "v1") != ErrAPI {
		t.Fatal("worker selected")
	}
	provider.Desired.Probe = "http"
	apps := []state.Application{provider}
	if err := h.bindAPI(&site, apps, local, "v1", true); err != nil {
		t.Fatal(err)
	}
	site.Active = &site.Desired
	for _, global := range []bool{false, true} {
		if h.bindAPI(&site, apps, Approval{Rollback: 3}, "v2", global) != ErrAPI {
			t.Fatal("changed previously approved version")
		}
	}
	if h.bindAPI(&site, apps, Approval{}, "", false) != ErrAPI {
		t.Fatal("removed version")
	}
	provider.Desired.APIVersion = "v2"
	if checkAPILinks(provider, []state.Application{site}) != ErrAPI {
		t.Fatal("incompatible change with active site")
	}
	site.Active = nil
	if checkAPILinks(provider, []state.Application{site}) != nil || checkAPILinks(site, []state.Application{provider}) != ErrAPI {
		t.Fatal("stopped site and resume")
	}
}

func TestLinkedSiteFollowsRoutes(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	db, err := state.Open(filepath.Join(dir, "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Test")
	must(err)
	h, err := New(db, "example.test")
	must(err)
	exe, err := os.Executable()
	must(err)
	c := state.Config{Path: exe, Kind: "process", Health: "/"}
	must(h.Configure("owner", "lab", "service", c, true))
	c.APIVersion = "v1"
	provider := state.Application{Environment: "lab", Key: "service", Desired: c, Active: &c}
	siteDir := t.TempDir()
	must(os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("site"), 0600))
	site := state.Application{Environment: "lab", Key: "site", Desired: state.Config{Kind: "static", Path: siteDir}}
	must(h.Configure("owner", "lab", "site", site.Desired, true))
	must(h.bindAPI(&site, []state.Application{provider}, Approval{API: "/lab/service/api"}, "v1", true))
	if site.Desired.APIApp != "service" || site.Desired.API != "/api" {
		t.Fatal(site.Desired)
	}
	site.Active = &site.Desired
	h.routes[site.Prefix()] = site
	h.routes[provider.Prefix()] = provider
	check := func(url, fixed, want string) {
		t.Helper()
		r := httptest.NewRequest("GET", "https://"+url+"runtime-config.json", nil)
		w := httptest.NewRecorder()
		h.serveApplication(w, r, fixed)
		if want == "" && w.Code != 503 || want != "" && (w.Code != 200 || !strings.Contains(w.Body.String(), "\"api\":\""+want+"\"")) {
			t.Fatal(url, w.Code, w.Body)
		}
	}
	check("example.test/lab/site/", "", "/lab/service/api")
	must(h.UpdateRoute("owner", state.Route{Environment: "lab", Alias: "renamed", Domain: "lab.example.test"}))
	must(h.UpdateRoute("owner", state.Route{Environment: "lab", App: "service", Alias: "server"}))
	check("example.test/renamed/site/", "", "/renamed/server/api")
	check("lab.example.test/site/", "", "/server/api")
	must(h.UpdateRoute("owner", state.Route{Environment: "lab", App: "site", Alias: "site", Domain: "site.example.test"}))
	check("site.example.test/", "", "")
	check("example.test/", site.Prefix(), "")
	c.APIVersion = "v2"
	check("example.test/renamed/site/", "", "")
	delete(h.routes, provider.Prefix())
	check("example.test/renamed/site/", "", "")
	if h.Healthy(site) {
		t.Fatal("site claims health without a provider")
	}
}
