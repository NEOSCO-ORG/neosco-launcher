package state

import (
	"errors"
	"path/filepath"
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
