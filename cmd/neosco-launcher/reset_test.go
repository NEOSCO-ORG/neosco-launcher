package main

import (
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"io"
	"path/filepath"
	"testing"
)

func TestResetOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "lab", `{"inFlight":"invalid","perMinute":60}`); err != nil {
		t.Fatal(err)
	}
	if err = db.SavePolicy("owner", "*", `{"perMinute":90}`); err != nil {
		t.Fatal(err)
	}
	reset := func(field string) error {
		return run(t.Context(), []string{"reset-override", "--data-dir", dir, "--scope", "lab", "--field", field}, io.Discard)
	}
	if err = reset("inFlight"); err == nil {
		t.Fatal("modified active store")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = reset("missing"); err == nil {
		t.Fatal("missing override accepted")
	}
	if err = reset("inFlight"); err != nil {
		t.Fatal(err)
	}
	db, err = state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p, err := db.Policies()
	if err != nil || p["lab"] != `{"perMinute":60}` || p["*"] != `{"perMinute":90}` {
		t.Fatal(p, err)
	}
}
