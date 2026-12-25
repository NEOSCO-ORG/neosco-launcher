package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func TestArtifactRetentionState(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = s.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: "/srv/site"}, true); err != nil {
		t.Fatal(err)
	}
	apps, err := s.Applications("lab")
	if err != nil || len(apps) != 1 || apps[0].RetainArtifacts != 3 {
		t.Fatal("default retention", apps, err)
	}
	for i := 1; i <= 5; i++ {
		cfg := Config{Kind: "static", Path: fmt.Sprintf("release-%d", i), Release: &Release{Source: "store", Repository: "test", Channel: "stable", Component: "site", Version: fmt.Sprintf("1.0.%d", i), SHA: fmt.Sprintf("%064d", i)}}
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec("INSERT INTO deployments(environment,app,actor,config) VALUES('lab','site','owner',?)", string(data)); err != nil {
			t.Fatal(err)
		}
	}
	history, err := s.History("lab", "site")
	if err != nil || len(history) != 3 || history[0].Release.Version != "1.0.5" || history[2].Release.Version != "1.0.3" {
		t.Fatal("default history limit", history, err)
	}
	for _, invalid := range []int{0, 51} {
		if _, err = s.SetRetention("owner", "lab", "site", invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted invalid retention", invalid, err)
		}
	}
	if _, err = s.SetRetention("owner", "lab", "missing", 2); !errors.Is(err, ErrMissing) {
		t.Fatal("missing application accepted", err)
	}
	if removed, err := s.SetRetention("owner", "lab", "site", 5); err != nil || len(removed) != 0 {
		t.Fatal("raising retention", removed, err)
	}
	history, err = s.History("lab", "site")
	if err != nil || len(history) != 5 {
		t.Fatal("raised retention history", history, err)
	}
	removed, err := s.SetRetention("owner", "lab", "site", 2)
	if err != nil || len(removed) != 3 || removed[0].Config.Path != "release-3" || removed[2].Config.Path != "release-1" {
		t.Fatal("lowered retention removed set", removed, err)
	}
	history, err = s.History("lab", "site")
	if err != nil || len(history) != 2 || history[0].Release.Version != "1.0.5" || history[1].Release.Version != "1.0.4" {
		t.Fatal("lowered retention history", history, err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM deployments WHERE environment='lab' AND app='site'").Scan(&count); err != nil || count != 2 {
		t.Fatal("deployment rows not pruned", count, err)
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "application.retention" || events[0].Target != "lab/site" || events[0].Actor != "owner" {
		t.Fatal("retention audit", events, err)
	}
}

func TestEnvironmentHistory(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, env := range []string{"lab", "other"} {
		if _, err = s.CreateEnvironment("owner", env, env); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"alpha", "beta", "empty"} {
		if err = s.ConfigureApp("owner", "lab", key, Config{Kind: "static", Path: "/srv/" + key}, true); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.ConfigureApp("owner", "other", "alpha", Config{Kind: "static", Path: "/srv/other"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetRetention("owner", "lab", "alpha", 2); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetRetention("owner", "lab", "beta", 4); err != nil {
		t.Fatal(err)
	}
	insert := func(env, app, ver string) {
		t.Helper()
		cfg := Config{Kind: "static", Path: "release-" + ver, Release: &Release{Source: "store", Repository: "test", Channel: "stable", Component: app, Version: ver, SHA: fmt.Sprintf("%064s", ver)}}
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.db.Exec("INSERT INTO deployments(environment,app,actor,config) VALUES(?,?,?,?)", env, app, "owner", string(data)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 5; i++ {
		insert("lab", "alpha", fmt.Sprintf("1.0.%d", i))
		insert("lab", "beta", fmt.Sprintf("2.0.%d", i))
	}
	insert("other", "alpha", "9.9.9")

	all, err := s.EnvironmentHistory("lab")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d apps in history map, want 2", len(all))
	}
	if _, ok := all["empty"]; ok {
		t.Fatal("empty app unexpectedly present in history map")
	}
	if len(all["alpha"]) != 2 || all["alpha"][0].Release.Version != "1.0.5" || all["alpha"][1].Release.Version != "1.0.4" {
		t.Fatalf("alpha history = %+v", all["alpha"])
	}
	if len(all["beta"]) != 4 || all["beta"][0].Release.Version != "2.0.5" || all["beta"][3].Release.Version != "2.0.2" {
		t.Fatalf("beta history = %+v", all["beta"])
	}
	for _, key := range []string{"alpha", "beta", "empty"} {
		single, err := s.History("lab", key)
		if err != nil {
			t.Fatal(err)
		}
		got := all[key]
		if got == nil {
			got = []Deployment{}
		}
		if len(got) != len(single) {
			t.Fatalf("%s: batch len %d != single len %d", key, len(got), len(single))
		}
		for i := range single {
			if got[i].ID != single[i].ID || got[i].Release.Version != single[i].Release.Version {
				t.Fatalf("%s[%d]: batch %+v != single %+v", key, i, got[i], single[i])
			}
		}
	}

	// Verify SQLite uses the deployment_history index.
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT app,id,actor,installed,config FROM (
 SELECT d.app,d.id,d.actor,d.installed,d.config,a.retain_artifacts,
  ROW_NUMBER() OVER (PARTITION BY d.app ORDER BY d.id DESC) AS rn
 FROM deployments d
 JOIN applications a ON a.environment=d.environment AND a.key=d.app
 WHERE d.environment=?
) WHERE rn<=retain_artifacts ORDER BY app,id DESC`, "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	usedIndex := false
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		if containsIndex(detail, "deployment_history") {
			usedIndex = true
		}
	}
	if !usedIndex {
		t.Fatal("EnvironmentHistory query plan did not use deployment_history index")
	}
}

func containsIndex(detail, name string) bool {
	return len(detail) >= len(name) && func() bool {
		for i := 0; i <= len(detail)-len(name); i++ {
			if detail[i:i+len(name)] == name {
				return true
			}
		}
		return false
	}()
}
