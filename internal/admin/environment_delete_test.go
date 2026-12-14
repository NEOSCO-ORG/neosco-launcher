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

func TestDeleteEnvironmentAPI(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	for _, key := range []string{"lab", "other"} {
		request(t, s, "environments", fmt.Sprintf(`{"name":%q,"key":%q}`, key, key), owner, csrf, 201)
	}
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
	if err = s.db.SaveDatabase("owner", "lab", state.Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	dbDir := filepath.Join(s.db.DataDir(), "databases", "lab", "store")
	if err = os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dbDir, "data.db"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	base := "environments/lab/delete"
	request(t, s, base, `{"confirm":true}`, editor, editorCSRF, 403)
	request(t, s, base, `{"confirm":true,"extra":true}`, owner, csrf, 400)
	request(t, s, base, `{"confirm":false}`, owner, csrf, 409)
	s.databaseJobs.Store("lab/store", true)
	request(t, s, base, `{"confirm":true}`, owner, csrf, 409)
	s.databaseJobs.Delete("lab/store")
	request(t, s, base, `{"confirm":true}`, owner, csrf, 204)
	envs, err := s.db.Environments()
	if err != nil || len(envs) != 1 || envs[0].Key != "other" {
		t.Fatal("environment remained", envs, err)
	}
	if apps, err := s.db.Applications("lab"); err != nil || len(apps) != 0 {
		t.Fatal("applications remained", apps, err)
	}
	if _, err = os.Stat(dbDir); !os.IsNotExist(err) {
		t.Fatal("database files remained", err)
	}
	if _, err = os.Stat(filepath.Join(dir, "index.html")); err != nil {
		t.Fatal("operator-owned site directory removed", err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/site/", nil))
	if w.Code != 404 {
		t.Fatal("deleted environment route still served", w.Code)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"environment.delete"`) || !strings.Contains(audit, `"target":"lab"`) {
		t.Fatal("environment deletion not audited", audit)
	}
	request(t, s, base, `{"confirm":true}`, owner, csrf, 404)
}
