package admin

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDatabasePermissions(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	base := "environments/lab/databases"
	create := `{"profile":{"engine":"sqlite","key":"store"},"create":true}`
	request(t, s, base, create, owner, csrf, 204)
	request(t, s, base, create, owner, csrf, 409)
	request(t, s, base+"/store/check", "{}", owner, csrf, 204)
	sql := `{"sql":"CREATE TABLE inventory (id INTEGER)"}`
	request(t, s, base+"/store/query", sql, owner, csrf, 400)
	request(t, s, base+"/store/query", `{"sql":"CREATE TABLE inventory (id INTEGER)","write":true}`, owner, csrf, 200)
	if !strings.Contains(request(t, s, base+"/store/schema", "{}", owner, csrf, 200).Body.String(), "inventory") {
		t.Fatal("missing table")
	}
	routes, err := s.db.Routes()
	if err != nil || len(routes) != 1 || routes[0].App != "" {
		t.Fatal("database was assigned a public route")
	}
	if err = s.db.ConfigureApp("owner", "lab", "store", state.Config{Kind: "static"}, true); err != state.ErrDuplicate {
		t.Fatal("application key reused")
	}
	pass := rand.Text()
	secret := rand.Text()
	d := state.Database{Key: "remote", Engine: "postgres", Host: "db.example.test", Port: 5432, Database: "warehouse", User: "tester"}
	if err = s.db.SaveDatabase("owner", "lab", d, secret, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_PG_DUMP", "relative")
	if info := request(t, s, base+"/remote/schedule", "", owner, csrf, 200).Body.String(); !strings.Contains(info, "NEOSCO_PG_DUMP") || strings.Contains(info, secret) {
		t.Fatal("missing tool diagnostics")
	}
	if err = s.db.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	got, credential, err := s.db.DatabaseCredential("lab", "remote")
	if err != nil || got != d || credential != secret {
		t.Fatal("lost password after rotation")
	}
	request(t, s, base, `{"profile":{"key":"remote","engine":"postgres","host":"other.example.test","user":"tester","database":"warehouse","port":5432}}`, owner, csrf, 400)
	export, err := s.db.Export("owner", "lab")
	if err != nil || len(export.Databases) != 2 || export.Databases[0] != "remote" {
		t.Fatal("missing connection names")
	}
	for _, path := range []string{base, "audit"} {
		body := request(t, s, path, "", owner, csrf, 200).Body.String()
		if strings.Contains(body, secret) || strings.Contains(body, "inventory") {
			t.Fatal("query or credential leaked")
		}
	}
	for _, role := range []string{"viewer", "operator", "admin"} {
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, token := signIn(t, s, role, pass, "")
		code := 403
		if role == "admin" {
			code = 200
		}
		listCode := code
		if role == "operator" {
			listCode = 200
		}
		body := request(t, s, base, "", user, token, listCode).Body.String()
		if role == "operator" && strings.Contains(body, "db.example.test") {
			t.Fatal("operator saw connection settings")
		}
		request(t, s, base+"/store/backups", "", user, token, listCode)
		request(t, s, base+"/store/schedule", "", user, token, code)
		if role != "admin" {
			request(t, s, base+"/store/schedule", `{"hours":0}`, user, token, 403)
			request(t, s, base+"/store/restore", "{}", user, token, 403)
		}
		if role == "operator" {
			request(t, s, base+"/store/backup", "{}", user, token, 204)
		}
		request(t, s, base, create, user, token, 403)
		request(t, s, base+"/store/query", `{"sql":"SELECT id FROM inventory"}`, user, token, code)
		request(t, s, "environments/other/databases/store/query", `{"sql":"SELECT 1"}`, user, token, 403)
	}

	list, err := s.db.Snapshots("lab", "store")
	if err != nil || len(list) != 1 {
		t.Fatal("missing backup")
	}
	request(t, s, base+"/store/restore", fmt.Sprintf(`{"id":%q,"confirm":"wrong"}`, list[0].ID), owner, csrf, 400)
	request(t, s, base+"/store/restore", fmt.Sprintf(`{"id":%q,"confirm":"lab/store"}`, list[0].ID), owner, csrf, 204)
}
