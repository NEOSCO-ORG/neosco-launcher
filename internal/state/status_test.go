package state

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatusDefaultsAndSaving(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateEnvironment("owner", "hidden", "Hidden"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "api", Config{Kind: "process", Path: "/bin/true"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDatabase("owner", "lab", Database{Key: "store", Engine: "sqlite"}, "", true); err != nil {
		t.Fatal(err)
	}
	view, err := s.Status()
	if err != nil || view.Enabled || view.Title != "Service status" || len(view.Environments) != 2 {
		t.Fatal("defaults", view, err)
	}
	for _, env := range view.Environments {
		if env.Visible {
			t.Fatal("environment visible by default")
		}
		for _, app := range env.Apps {
			if app.Visible {
				t.Fatal("application visible by default")
			}
			if app.Key == "store" {
				t.Fatal("database appeared in status settings")
			}
		}
	}
	for _, bad := range []StatusUpdate{
		{Title: ""},
		{Title: "   "},
		{Title: strings.Repeat("x", 81)},
		{Title: "line\nbreak"},
		{Title: "Status", Environments: []string{"missing"}},
		{Title: "Status", Applications: []string{"lab/store"}},
		{Title: "Status", Applications: []string{"hidden/api"}},
	} {
		if err = s.SaveStatus("owner", bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted %#v: %v", bad, err)
		}
	}
	if view, err = s.Status(); err != nil || view.Title != "Service status" || view.Enabled {
		t.Fatal("invalid update changed settings", view, err)
	}
	if err = s.SaveStatus("owner", StatusUpdate{
		Enabled:      true,
		Title:        "  Service status  ",
		Environments: []string{"lab"},
		Applications: []string{"lab/api"},
	}); err != nil {
		t.Fatal(err)
	}
	view, err = s.Status()
	if err != nil || !view.Enabled || view.Title != "Service status" {
		t.Fatal("saved settings", view, err)
	}
	visibleEnvs := 0
	var apiVisible, siteVisible bool
	for _, env := range view.Environments {
		if env.Visible {
			visibleEnvs++
			if env.Key != "lab" {
				t.Fatal("unexpected visible environment", env.Key)
			}
		}
		for _, app := range env.Apps {
			if env.Key == "lab" && app.Key == "api" {
				apiVisible = app.Visible
			}
			if env.Key == "lab" && app.Key == "site" {
				siteVisible = app.Visible
			}
		}
	}
	if visibleEnvs != 1 || !apiVisible || siteVisible {
		t.Fatal("visibility not saved", visibleEnvs, apiVisible, siteVisible)
	}
	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{}
	for _, event := range events {
		actions[event.Action+"@"+event.Target] = event.Actor
	}
	for _, key := range []string{"status.configure@true/Service status", "status.environment@lab", "status.application@lab/api"} {
		if actions[key] != "owner" {
			t.Fatalf("missing audit %s: %v", key, actions)
		}
	}
	if err = s.SaveStatus("owner", StatusUpdate{Enabled: false, Title: "Service status"}); err != nil {
		t.Fatal(err)
	}
	envs, err := s.Environments()
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range envs {
		if env.StatusVisible {
			t.Fatal("environment visibility not cleared")
		}
	}
	apps, err := s.Applications("")
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		if app.StatusVisible {
			t.Fatal("application visibility not cleared")
		}
	}
}

func TestSchema32UpgradeAddsStatusDefaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 32; i++ {
		ddl, err := migrations.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(ddl)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(fmt.Sprintf(`
 INSERT INTO settings(id,admin_port) VALUES(1,20000);
 INSERT INTO environments(key,name,port) VALUES('lab','Lab',20016);
 INSERT INTO applications(environment,key,port,desired) VALUES('lab','api',20016,'{"kind":"process","path":"/bin/true"}');
 PRAGMA application_id=%d; PRAGMA user_version=32;`, applicationID)); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	view, err := s.Status()
	if err != nil || view.Enabled || view.Title != "Service status" || len(view.Environments) != 1 || view.Environments[0].Visible || len(view.Environments[0].Apps) != 1 || view.Environments[0].Apps[0].Visible || view.Environments[0].Apps[0].Key != "api" {
		t.Fatal("upgrade defaults", view, err)
	}
}
