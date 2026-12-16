package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPublicStatusPageAndProbes(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Public Lab")
	must(err)
	_, err = db.CreateEnvironment("owner", "hidden", "Secret Environment")
	must(err)
	makeSite := func(text string) string {
		dir := t.TempDir()
		must(os.WriteFile(filepath.Join(dir, "index.html"), []byte(text), 0600))
		return dir
	}
	siteDir := makeSite("public")
	hiddenDir := makeSite("hidden")
	secretDir := makeSite("secret")
	must(db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: siteDir}, true))
	must(db.ConfigureApp("owner", "lab", "private-app", state.Config{Kind: "static", Path: hiddenDir}, true))
	must(db.ConfigureApp("owner", "hidden", "secret", state.Config{Kind: "static", Path: secretDir}, true))
	h, err := New(db, "example.test")
	must(err)
	must(h.Change("owner", "lab", "site", "start"))
	must(h.Change("owner", "lab", "private-app", "start"))
	must(h.Change("owner", "hidden", "secret", "start"))
	get := func(path, method string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "http://example.test"+path, nil))
		return w
	}
	if w := get("/neosco-launcher/status", "GET"); w.Code != 404 {
		t.Fatal("disabled status page", w.Code)
	}
	if w := get("/neosco-launcher/livez", "GET"); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatal("livez", w.Code, w.Body.String())
	}
	if w := get("/neosco-launcher/readyz", "GET"); w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || !strings.Contains(w.Body.String(), `"ready"`) {
		t.Fatal("readyz", w.Code, w.Body.String())
	}
	if w := get("/neosco-launcher/readyz", "HEAD"); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("readyz HEAD", w.Code, w.Body.String())
	}
	if w := get("/neosco-launcher/livez", "POST"); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatal("probe method", w.Code, w.Header().Get("Allow"))
	}
	if w := get("/neosco-launcher/status/extra", "GET"); w.Code != 404 {
		t.Fatal("status subpath", w.Code)
	}
	if w := get("/neosco-launcher/api/v1/session", "GET"); w.Code != 404 {
		t.Fatal("reserved admin path exposed", w.Code)
	}
	must(db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      true,
		Title:        "<Status> & more",
		Environments: []string{"lab"},
		Applications: []string{"lab/site"},
	}))
	check := func(expected ...string) string {
		t.Helper()
		var body string
		paths := []string{"/neosco-launcher/status", "/neosco-launcher/status/"}
		for i, path := range paths {
			w := get(path, "GET")
			if w.Code != 200 || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
				t.Fatal("status response", path, w.Code, w.Header())
			}
			if i == 0 {
				body = w.Body.String()
			} else if w.Body.String() != body {
				t.Fatal("status path variants differ")
			}
			for _, part := range expected {
				if !strings.Contains(w.Body.String(), part) {
					t.Fatalf("missing %q in %s", part, w.Body.String())
				}
			}
		}
		return body
	}
	body := check("&lt;Status&gt; &amp; more", "Public Lab", "site", "Operational")
	for _, forbidden := range []string{"<Status>", "Secret Environment", "private-app", "secret", "owner", siteDir, hiddenDir, secretDir} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("status page leaked %q: %s", forbidden, body)
		}
	}
	if w := get("/neosco-launcher/status", "HEAD"); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("status HEAD", w.Code, w.Body.String())
	}
	must(db.SetDisplayName("owner", "lab", "site", "internal display name"))
	must(db.SaveStatus("owner", state.StatusUpdate{Enabled: true, Title: "Status", Environments: []string{"lab"}, Applications: []string{"lab/site"}, Labels: map[string]string{"lab/site": "Public <portal>"}}))
	if body = check("Public &lt;portal&gt;"); strings.Contains(body, "internal display name") || strings.Contains(body, "Public <portal>") {
		t.Fatal("unsafe public label")
	}
	must(h.Change("owner", "lab", "site", "hold"))
	check("Maintenance")
	must(h.Change("owner", "lab", "site", "resume"))
	check("Operational")
	must(h.Change("owner", "lab", "site", "stop"))
	check("Unavailable")
	must(h.Change("owner", "lab", "site", "start"))
	must(h.setPaused("owner", "lab", true))
	check("Unavailable")
	must(h.setPaused("owner", "lab", false))
	check("Operational")
	must(db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      true,
		Title:        "<Status> & more",
		Environments: []string{"lab"},
	}))
	body = check("No public services are currently listed.")
	if strings.Contains(body, "Public Lab") || strings.Contains(body, "site") {
		t.Fatal("opted-out application listed")
	}
	must(db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      true,
		Title:        "<Status> & more",
		Applications: []string{"lab/site"},
	}))
	body = check("No public services are currently listed.")
	if strings.Contains(body, "Public Lab") {
		t.Fatal("appeared under hidden environment")
	}
	must(db.SaveStatus("owner", state.StatusUpdate{
		Enabled:      false,
		Title:        "<Status> & more",
		Environments: []string{"lab"},
		Applications: []string{"lab/site"},
	}))
	if w := get("/neosco-launcher/status", "GET"); w.Code != 404 {
		t.Fatal("status page remained after disable", w.Code)
	}
	if w := get("/neosco-launcher/livez", "GET"); w.Code != 204 {
		t.Fatal("probe depends on status page", w.Code)
	}
}
