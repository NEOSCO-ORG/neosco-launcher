package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/database"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDiagnostics(t *testing.T) {
	s, code := newServer(t)
	cookie, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, cookie, csrf, 201)
	host, err := hosting.New(s.db, "")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(host)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"alex","password":%q,"create":true,"roles":{"lab":"admin"}}`, pass), cookie, csrf, 204)
	user, auth := signIn(t, s, "alex", pass, "")
	request(t, s, "diagnostics", `{"kind":"local"}`, user, auth, 403)
	request(t, s, "diagnostics", `{"kind":"source","url":"https://example.test"}`, cookie, csrf, 400)
	var calls atomic.Int32
	var missing atomic.Bool
	token := rand.Text()
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != "GET" {
			t.Error("invalid discovery")
		}
		if r.URL.Path == "/api/v1/repositories" {
			fmt.Fprint(w, `{"items":[{"key":"fixture"}],"pagination":{"page":1,"total_pages":1}}`)
			return
		}
		if missing.Load() {
			http.Error(w, token, 404)
			return
		}
		fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
	}))
	defer remote.Close()
	s.transport = remote.Client().Transport
	if err = s.db.SetSource("owner", "lab", "registry", remote.URL, token); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_PG_DUMP", "relative")
	db := state.Database{Engine: "postgres", Key: "network", Host: "db.example.test", Database: "private", User: "service", Port: 5432}
	if err = s.db.SaveDatabase("owner", "lab", db, pass, true); err != nil {
		t.Fatal(err)
	}
	file := state.Database{Engine: "sqlite", Key: "data"}
	target := database.Target{Path: s.db.DatabasePath("lab", "data"), Profile: file}
	if err = target.Check(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SaveDatabase("owner", "lab", file, "", true); err != nil {
		t.Fatal(err)
	}
	run := func(input string) map[string]diagnostic {
		t.Helper()
		body := request(t, s, "diagnostics", input, cookie, csrf, 200).Body
		for _, sensitive := range []string{pass, token, remote.URL, db.Host, target.Path, "fixture"} {
			if strings.Contains(body.String(), sensitive) {
				t.Fatal("diagnostics leaked private information")
			}
		}
		var result []diagnostic
		if json.Unmarshal(body.Bytes(), &result) != nil {
			t.Fatal("invalid diagnostics")
		}
		out := map[string]diagnostic{}
		for _, v := range result {
			out[v.Name] = v
		}
		return out
	}
	checks := run(`{"kind":"local"}`)
	if calls.Load() != 0 || checks["State storage"].Status != "passed" || checks["Application TCP listener"].Status != "failed" || !strings.Contains(checks["Backup tools · postgres"].Detail, "NEOSCO_PG_DUMP") || checks["Release source · lab/registry"].Status != "unchecked" {
		t.Fatal(checks)
	}
	source := `{"kind":"source","environment":"lab","key":"registry"}`
	if run(source)["Release source · lab/registry"].Status != "passed" || calls.Load() != 2 {
		t.Fatal("discovery")
	}
	missing.Store(true)
	if !strings.Contains(run(source)["Release source · lab/registry"].Detail, "catalog.json") {
		t.Fatal("missing catalog guidance")
	}
	if run(`{"kind":"database","environment":"lab","key":"data"}`)["Database · lab/data"].Status != "passed" {
		t.Fatal("driver check")
	}
}

func TestNetworkEngineToolDiagnostics(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, owner, csrf, 201)
	host, err := hosting.New(s.db, "")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(host)
	for _, name := range []string{"NEOSCO_MSSQL_SCRIPTER", "NEOSCO_SQLCMD", "NEOSCO_EXP", "NEOSCO_IMP"} {
		t.Setenv(name, "relative")
	}
	secret := rand.Text()
	for _, profile := range []state.Database{
		{Key: "sqlserver", Engine: "sqlserver", Host: "db.example.test", Port: 1433, Database: "app", User: "tester"},
		{Key: "oracle", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "APP_OWNER"},
	} {
		if err := s.db.SaveDatabase("owner", "lab", profile, secret, true); err != nil {
			t.Fatal(err)
		}
		info := request(t, s, "environments/lab/databases/"+profile.Key+"/schedule", "", owner, csrf, 200).Body.String()
		if strings.Contains(info, secret) {
			t.Fatal("tool diagnostics leaked password")
		}
		checks := map[string]diagnostic{}
		var result []diagnostic
		if err := json.Unmarshal(request(t, s, "diagnostics", `{"kind":"local"}`, owner, csrf, 200).Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		for _, item := range result {
			checks[item.Name] = item
		}
		want := "Backup tools · " + profile.Engine
		detail := checks[want].Detail
		if profile.Engine == "sqlserver" {
			if !strings.Contains(info, "NEOSCO_MSSQL_SCRIPTER") || !strings.Contains(info, "NEOSCO_SQLCMD") || !strings.Contains(detail, "NEOSCO_MSSQL_SCRIPTER") {
				t.Fatal("missing SQL Server tool diagnostics", info, detail)
			}
		} else if !strings.Contains(info, "NEOSCO_EXP") || !strings.Contains(info, "NEOSCO_IMP") || !strings.Contains(detail, "NEOSCO_EXP") {
			t.Fatal("missing Oracle tool diagnostics", info, detail)
		}
	}
}
