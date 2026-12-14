package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeleteApplicationState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "api", Config{Kind: "process", Path: "/bin/true"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "keep", Config{Kind: "static", Path: "/srv/keep"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	active, err := json.Marshal(Config{Kind: "static", Path: "/srv/site"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE applications SET active=? WHERE environment='lab' AND key='site'", string(active)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DeleteApplication("owner", "lab", "site"); !errors.Is(err, ErrActive) {
		t.Fatal("deleted active application", err)
	}
	if _, err = s.db.Exec("UPDATE applications SET active=NULL WHERE environment='lab' AND key='site'"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecret("owner", "lab", "api", "APP_KEY", "secret", false, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveShared("owner", SharedChange{Name: "SHARED_KEY", Value: "shared", Environments: []string{"lab"}}); err != nil {
		t.Fatal(err)
	}
	if err = s.GrantShared("owner", "lab", "api", "SHARED_KEY", false); err != nil {
		t.Fatal(err)
	}
	if err = s.SetRoute("owner", Route{Environment: "lab", App: "api", Alias: "api-public", Domain: "api.example.test", Default: true, Port: 8101}); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePolicy("owner", "lab/api", `{"deny":["192.0.2.2"]}`); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePage("owner", PageKey{Scope: "lab/api", Status: 404}, Page{Template: "<h1>missing</h1>"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if err = s.ScheduleWindows("owner", "lab", []string{"api"}, now+60, now+3600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO temporary_bans(id,environment,app,address,expires,level) VALUES('ban1','lab','api','192.0.2.5',?,1)", now+60); err != nil {
		t.Fatal(err)
	}
	incident, err := s.db.Exec("INSERT INTO incidents(environment,app,reason,critical,opened,reminder) VALUES('lab','api','test',0,?,?)", now, now+3600)
	if err != nil {
		t.Fatal(err)
	}
	incidentID, _ := incident.LastInsertId()
	if _, err = s.db.Exec("INSERT INTO alert_targets(name,kind,critical) VALUES('notify','webhook',1); INSERT INTO deliveries(target,event,incident) VALUES('notify','opened',?)", incidentID); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Kind: "static", Path: "release-old", Release: &Release{Version: "1.0.0", Source: "store"}}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO deployments(environment,app,actor,config) VALUES('lab','api','owner',?)", string(data)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO placeholders(environment,app,name) VALUES('lab','api','GONE')"); err != nil {
		t.Fatal(err)
	}
	removed, err := s.DeleteApplication("owner", "lab", "api")
	if err != nil || len(removed) != 1 || removed[0].Config.Path != "release-old" {
		t.Fatal("delete result", removed, err)
	}
	if _, err = s.DeleteApplication("owner", "lab", "api"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing application deletion", err)
	}
	apps, err := s.Applications("lab")
	if err != nil || len(apps) != 2 {
		t.Fatal("remaining applications", apps, err)
	}
	for _, app := range apps {
		if app.Key == "api" {
			t.Fatal("deleted application remained")
		}
	}
	checks := []struct {
		query string
		args  []any
	}{
		{"SELECT COUNT(*) FROM routing WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM secrets WHERE scope='process' AND owner='lab/api'", nil},
		{"SELECT COUNT(*) FROM secret_grants WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM traffic_policy WHERE scope='lab/api'", nil},
		{"SELECT COUNT(*) FROM error_pages WHERE scope='lab/api'", nil},
		{"SELECT COUNT(*) FROM maintenance_windows WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM temporary_bans WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM deployments WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM placeholders WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM process_cleanup WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM incidents WHERE environment='lab' AND app='api'", nil},
		{"SELECT COUNT(*) FROM deliveries WHERE incident=?", []any{incidentID}},
	}
	for _, check := range checks {
		var count int
		if err = s.db.QueryRow(check.query, check.args...).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s left %d rows: %v", check.query, count, err)
		}
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "application.delete" || events[0].Target != "lab/api" || events[0].Outcome != OutcomeSuccess {
		t.Fatal("delete audit", events, err)
	}
}

func TestDeleteDatabaseState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDatabase("owner", "lab", Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDatabase("owner", "lab", Database{Key: "pg", Engine: "postgres", Host: "db.example.test", Port: 5432, Database: "demo", User: "u"}, "password", true); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDatabase("owner", "lab", Database{Key: "other", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err = s.SaveSnapshot("owner", "lab", "store", Snapshot{ID: "snap1", Actor: "owner", Created: now, Size: 1, Digest: "abc", Destination: "lab/store"}); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSchedule("owner", Schedule{Env: "lab", Key: "store", Hours: 1, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO incidents(environment,app,reason,critical,opened,reminder) VALUES('lab','store','Scheduled backup failed',1,?,?)", now.Unix(), now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO alert_targets(name,kind,critical) VALUES('notify','webhook',1); INSERT INTO deliveries(target,event,incident) SELECT 'notify','opened',id FROM incidents WHERE environment='lab' AND app='store'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO placeholders(environment,app,name) VALUES('lab','@database','store')"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.DataDir(), "databases", "lab", "store")
	if err = os.MkdirAll(filepath.Join(dir, "backups"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "data.db"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteDatabase("owner", "lab", "store"); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteDatabase("owner", "lab", "store"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing database deletion", err)
	}
	if err = s.DeleteDatabase("owner", "lab", "pg"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.DatabaseCredential("lab", "pg"); !errors.Is(err, ErrMissing) {
		t.Fatal("pg credential still accessible", err)
	}
	if err = s.RemoveDatabaseFiles("lab", "store"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("database files remained", err)
	}
	if err = s.RemoveDatabaseFiles("../lab", "store"); !errors.Is(err, ErrInvalid) {
		t.Fatal("path traversal accepted", err)
	}
	items, err := s.Databases("lab")
	if err != nil || len(items) != 1 || items[0].Key != "other" {
		t.Fatal("unrelated database removed", items, err)
	}
	checks := []struct {
		query string
		args  []any
	}{
		{"SELECT COUNT(*) FROM snapshots WHERE environment='lab' AND app='store'", nil},
		{"SELECT COUNT(*) FROM backup_schedules WHERE environment='lab' AND app='store'", nil},
		{"SELECT COUNT(*) FROM secrets WHERE scope='database' AND owner='lab' AND field='pg'", nil},
		{"SELECT COUNT(*) FROM incidents WHERE environment='lab' AND app='store'", nil},
		{"SELECT COUNT(*) FROM placeholders WHERE environment='lab' AND app='@database' AND name='store'", nil},
	}
	for _, check := range checks {
		var count int
		if err = s.db.QueryRow(check.query, check.args...).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s left %d rows: %v", check.query, count, err)
		}
	}
	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "database.delete" && event.Target == "lab/store" && event.Outcome == OutcomeSuccess {
			found = true
		}
	}
	if !found {
		t.Fatal("database delete audit missing", events)
	}
}

func TestDeleteEnvironmentState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, key := range []string{"lab", "other"} {
		if _, err = s.CreateEnvironment("owner", key, key); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.ConfigureApp("owner", "lab", "api", Config{Kind: "process", Path: "/bin/true"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "other", "keep", Config{Kind: "process", Path: "/bin/true"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSecret("owner", "lab", "api", "APP_KEY", "secret", false, nil); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveShared("owner", SharedChange{Name: "SHARED", Value: "value", Environments: []string{"lab", "other"}}); err != nil {
		t.Fatal(err)
	}
	if err = s.GrantShared("owner", "lab", "api", "SHARED", false); err != nil {
		t.Fatal(err)
	}
	if err = s.GrantShared("owner", "other", "keep", "SHARED", false); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDatabase("owner", "lab", Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err = s.SaveSnapshot("owner", "lab", "store", Snapshot{ID: "snap1", Actor: "owner", Created: now, Size: 1, Digest: "abc", Destination: "lab/store"}); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveSchedule("owner", Schedule{Env: "lab", Key: "store", Hours: 1, Keep: 2}); err != nil {
		t.Fatal(err)
	}
	if err = s.SetSource("owner", "lab", "builds", "https://source.example.test", "token"); err != nil {
		t.Fatal(err)
	}
	src, err := s.Sources("lab")
	if err != nil || len(src) != 1 {
		t.Fatal("source setup", src, err)
	}
	if err = s.Remember("lab", src[0], "repo", "stable", 1, "hash"); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePolicy("owner", "lab", `{"deny":["192.0.2.2"]}`); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePolicy("owner", "lab/api", `{"methods":["GET"]}`); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePage("owner", PageKey{Scope: "lab", Status: 404}, Page{Template: "<h1>env</h1>"}); err != nil {
		t.Fatal(err)
	}
	if err = s.SavePage("owner", PageKey{Scope: "lab/api", Status: 503}, Page{Template: "<h1>app</h1>"}); err != nil {
		t.Fatal(err)
	}
	if err = s.ScheduleWindows("owner", "lab", []string{"api"}, time.Now().Unix()+60, time.Now().Unix()+3600); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureAlert("owner", "save", AlertTarget{Name: "lab-alert", Kind: "webhook", Environment: "lab", Critical: true}, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO incidents(environment,app,reason,critical,opened,reminder) VALUES('lab','api','test',0,?,?)", time.Now().Unix(), time.Now().Unix()+3600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("INSERT INTO deliveries(target,event,incident) SELECT 'lab-alert','opened',id FROM incidents WHERE environment='lab'"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureUser("owner", Identity{Username: "scoped", Roles: map[string]string{"lab": "admin", "other": "viewer"}}, &Account{Username: "scoped", Salt: []byte{1}, Hash: []byte{2}}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.RemoveLogDirectory("lab"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.DataDir(), "databases", "lab", "store")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = s.RemoveEnvironmentFiles("lab"); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(s.DataDir(), "databases", "lab")); !os.IsNotExist(err) {
		t.Fatal("environment database directory remained")
	}
	if err = s.DeleteEnvironment("owner", "lab"); err != nil {
		t.Fatal(err)
	}
	if err = s.DeleteEnvironment("owner", "lab"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing environment deletion", err)
	}
	envs, err := s.Environments()
	if err != nil || len(envs) != 1 || envs[0].Key != "other" {
		t.Fatal("remaining environments", envs, err)
	}
	if apps, err := s.Applications("other"); err != nil || len(apps) != 1 {
		t.Fatal("unrelated application removed", apps, err)
	}
	if _, _, err = s.Lookup("scoped"); err != nil {
		t.Fatal("scoped user removed", err)
	}
	var roles int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM roles WHERE environment='lab'").Scan(&roles); err != nil || roles != 0 {
		t.Fatal("lab roles remained", roles, err)
	}
	if grants, err := s.SharedSecrets(""); err != nil || len(grants) != 1 || len(grants[0].Environments) != 1 || grants[0].Environments[0] != "other" {
		t.Fatal("shared secret delegation cleanup", grants, err)
	}
	checks := []struct {
		query string
		args  []any
	}{
		{"SELECT COUNT(*) FROM applications WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM databases WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM snapshots WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM backup_schedules WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM sources WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM freshness WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM routing WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM traffic_policy WHERE scope='lab' OR scope LIKE 'lab/%'", nil},
		{"SELECT COUNT(*) FROM error_pages WHERE scope='lab' OR scope LIKE 'lab/%'", nil},
		{"SELECT COUNT(*) FROM maintenance_windows WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM alert_targets WHERE environment='lab'", nil},
		{"SELECT COUNT(*) FROM secrets WHERE (scope='process' AND owner LIKE 'lab/%') OR (scope IN ('database','source') AND owner='lab') OR (scope='alert' AND field='lab-alert')", nil},
		{"SELECT COUNT(*) FROM incidents WHERE environment='lab'", nil},
	}
	for _, check := range checks {
		var count int
		if err = s.db.QueryRow(check.query, check.args...).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s left %d rows: %v", check.query, count, err)
		}
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "environment.delete" || events[0].Target != "lab" {
		t.Fatal("environment delete audit", events, err)
	}
}

func TestMoveEnvironmentBlockState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateEnvironment("owner", "other", "Other"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	active, err := json.Marshal(Config{Kind: "static", Path: "/srv/site"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE applications SET active=? WHERE environment='lab' AND key='site'", string(active)); err != nil {
		t.Fatal(err)
	}
	if err = s.MoveEnvironment("owner", "lab", 20048); !errors.Is(err, ErrActive) {
		t.Fatal("moved environment with active application", err)
	}
	if _, err = s.db.Exec("UPDATE applications SET active=NULL WHERE environment='lab' AND key='site'"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []int{20000, 20015, 20017, 30000} {
		if err = s.MoveEnvironment("owner", "lab", invalid); !errors.Is(err, ErrPortBlock) {
			t.Fatal("accepted invalid block", invalid, err)
		}
	}
	if err = s.MoveEnvironment("owner", "lab", 20032); !errors.Is(err, ErrPortBlock) {
		t.Fatal("accepted assigned block", err)
	}
	if err = s.MoveEnvironment("owner", "missing", 20048); !errors.Is(err, ErrMissing) {
		t.Fatal("missing environment", err)
	}
	if err = s.MoveEnvironment("owner", "lab", 20048); err != nil {
		t.Fatal(err)
	}
	if err = s.MoveEnvironment("owner", "lab", 20048); err != nil {
		t.Fatal("idempotent move failed", err)
	}
	envs, err := s.Environments()
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range envs {
		if env.Key == "lab" && env.Port != 20048 {
			t.Fatal("environment port", env)
		}
	}
	if err = s.ConfigureApp("owner", "lab", "second", Config{Kind: "static", Path: "/srv/second"}, true); err != nil {
		t.Fatal(err)
	}
	apps, err := s.Applications("lab")
	if err != nil || len(apps) != 2 {
		t.Fatal("new application", apps, err)
	}
	for _, app := range apps {
		if app.Key == "site" && app.Port != 20048 {
			t.Fatal("existing application did not move to new block", app.Port)
		}
		if app.Key == "second" && app.Port != 20049 {
			t.Fatal("new application did not use moved block", app.Port)
		}
	}
	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "environment.move" && event.Target == "lab/20048" && event.Outcome == OutcomeSuccess {
			found = true
		}
	}
	if !found {
		t.Fatal("move audit missing", events)
	}
}
