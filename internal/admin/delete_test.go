package admin

import (
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDeleteApplicationAPI(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("site"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: dir}, true); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	viewerPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"viewer","password":%q,"roles":{"lab":"viewer"}}`, viewerPass), owner, csrf, 204)
	viewer, viewerCSRF := signIn(t, s, "viewer", viewerPass, "")
	base := "environments/lab/apps/site/delete"
	request(t, s, base, `{"confirm":true}`, viewer, viewerCSRF, 403)
	request(t, s, base, `{"confirm":true,"extra":true}`, editor, editorCSRF, 400)
	request(t, s, base, `{"confirm":false}`, editor, editorCSRF, 409)
	request(t, s, base, `{"confirm":true}`, editor, editorCSRF, 204)
	if apps, err := s.db.Applications("lab"); err != nil || len(apps) != 0 {
		t.Fatal("application remained", apps, err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/site/", nil))
	if w.Code != 404 {
		t.Fatal("deleted application still routed", w.Code)
	}
	if _, err = os.Stat(filepath.Join(dir, "index.html")); err != nil {
		t.Fatal("operator-owned site directory removed", err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"application.delete"`) || !strings.Contains(audit, `"target":"lab/site"`) {
		t.Fatal("deletion not audited", audit)
	}
	request(t, s, base, `{"confirm":true}`, owner, csrf, 404)
}
