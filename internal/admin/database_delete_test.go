package admin

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDeleteDatabaseAPI(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	if err := s.db.SaveDatabase("owner", "lab", state.Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	dataRoot := filepath.Join(s.db.DataDir(), "databases", "lab", "store")
	if err := os.MkdirAll(filepath.Join(dataRoot, "backups", "snap1"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataRoot, "data.db"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataRoot, "backups", "snap1", "payload"), []byte("backup"), 0600); err != nil {
		t.Fatal(err)
	}
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"editor","password":%q,"roles":{"lab":"admin"}}`, pass), owner, csrf, 204)
	editor, editorCSRF := signIn(t, s, "editor", pass, "")
	viewerPass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"create":true,"username":"viewer","password":%q,"roles":{"lab":"viewer"}}`, viewerPass), owner, csrf, 204)
	viewer, viewerCSRF := signIn(t, s, "viewer", viewerPass, "")
	base := "environments/lab/databases/store/delete"
	request(t, s, base, `{"confirm":true}`, viewer, viewerCSRF, 403)
	request(t, s, base, `{"confirm":true,"extra":true}`, editor, editorCSRF, 400)
	request(t, s, base, `{"confirm":false}`, editor, editorCSRF, 409)
	request(t, s, base, `{"confirm":true}`, editor, editorCSRF, 204)
	if items, err := s.db.Databases("lab"); err != nil || len(items) != 0 {
		t.Fatal("database profile remained", items, err)
	}
	if _, err := os.Stat(dataRoot); !os.IsNotExist(err) {
		t.Fatal("launcher-managed database files remained", err)
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"database.delete"`) || !strings.Contains(audit, `"target":"lab/store"`) {
		t.Fatal("database deletion not audited", audit)
	}
	request(t, s, base, `{"confirm":true}`, owner, csrf, 404)
}
