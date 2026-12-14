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
