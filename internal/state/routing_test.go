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
