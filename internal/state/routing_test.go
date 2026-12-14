package state

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouteCanonicalMode(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	routes, err := s.Routes()
	if err != nil || len(routes) != 1 || routes[0].Canonical != "off" {
		t.Fatal("default canonical mode", routes, err)
	}
	bad := routes[0]
	bad.Canonical = "invalid"
	if err = s.SetRoute("owner", bad); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid canonical mode accepted", err)
	}
	r := routes[0]
	r.Domain = "lab.test"
	r.Canonical = "redirect"
	if err = s.SetRoute("owner", r); err != nil {
		t.Fatal(err)
	}
	routes, err = s.Routes()
	if err != nil || len(routes) != 1 || routes[0].Domain != "lab.test" || routes[0].Canonical != "redirect" {
		t.Fatal("saved canonical mode", routes, err)
	}
	r.Canonical = ""
	if err = s.SetRoute("owner", r); err != nil {
		t.Fatal(err)
	}
	routes, err = s.Routes()
	if err != nil || routes[0].Canonical != "off" {
		t.Fatal("empty canonical mode did not reset", routes, err)
	}
}

func TestEnvironmentGroupLabel(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	e, err := s.AddEnvironment("owner", Environment{Key: "lab", Name: "Lab", Group: "Team A"})
	if err != nil || e.Group != "Team A" {
		t.Fatal("create group", e, err)
	}
	envs, err := s.Environments()
	if err != nil || len(envs) != 1 || envs[0].Group != "Team A" {
		t.Fatal("stored group", envs, err)
	}
	group := "Team B"
	if err = s.EditEnvironment("owner", "lab", "Lab 2", nil, &group); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Repeat("x", 41), "line\nbreak", "tab\tlabel"} {
		if err = s.EditEnvironment("owner", "lab", "Lab 2", nil, &bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid group accepted", bad, err)
		}
	}
	out, err := s.Export("owner", "lab")
	if err != nil || out.Group != "Team B" {
		t.Fatal("export group", out, err)
	}
	out.Key = "copy"
	out.Name = "Copy"
	imported, err := s.Import("owner", out)
	if err != nil || imported.Group != "Team B" {
		t.Fatal("imported group", imported, err)
	}
	out.Key = "bad"
	out.Group = strings.Repeat("x", 41)
	if _, err = s.Import("owner", out); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid imported group accepted", err)
	}
}

func TestApplicationDisplayName(t *testing.T) {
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
	if err != nil || len(apps) != 1 || apps[0].DisplayName != "" {
		t.Fatal("default display name", apps, err)
	}
	for _, bad := range []string{strings.Repeat("x", 81), "line\nbreak", "tab\tlabel"} {
		if err = s.SetDisplayName("owner", "lab", "site", bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid display name accepted", bad, err)
		}
	}
	if err = s.SetDisplayName("owner", "lab", "missing", "Missing"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing app accepted", err)
	}
	if err = s.SetDisplayName("owner", "lab", "site", "Public site"); err != nil {
		t.Fatal(err)
	}
	apps, err = s.Applications("lab")
	if err != nil || apps[0].DisplayName != "Public site" {
		t.Fatal("stored display name", apps, err)
	}
	out, err := s.Export("owner", "lab")
	if err != nil || len(out.Apps) != 1 || out.Apps[0].DisplayName != "Public site" {
		t.Fatal("export display name", out, err)
	}
	out.Key = "copy"
	out.Name = "Copy"
	if _, err = s.Import("owner", out); err != nil {
		t.Fatal(err)
	}
	copied, err := s.Applications("copy")
	if err != nil || len(copied) != 1 || copied[0].DisplayName != "Public site" {
		t.Fatal("imported display name", copied, err)
	}
	out.Key = "bad"
	out.Apps[0].DisplayName = strings.Repeat("x", 81)
	if _, err = s.Import("owner", out); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid imported display name accepted", err)
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "application.label" && event.Target == "lab/site" {
			found = true
		}
	}
	if !found {
		t.Fatal("display name audit missing", events)
	}
}
