package state

import (
	"fmt"
	"testing"
)

func TestEnvironmentRegression(t *testing.T) {
	newDB := func(t *testing.T) *Store {
		db, err := Open(t.TempDir()+"/db", "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
			t.Fatal(err)
		}
		return db
	}
	t.Run("gaps", func(t *testing.T) {
		db := newDB(t)
		if err := db.MoveEnvironment("owner", "lab", 29984); err != nil {
			t.Fatal(err)
		}
		if _, err := db.CreateEnvironment("owner", "next", "Next"); err != nil {
			t.Errorf("cannot create second environment with all lower blocks empty: %v", err)
		}
	})
	t.Run("static", func(t *testing.T) {
		db := newDB(t)
		for i := 0; i < BlockSize; i++ {
			if err := db.ConfigureApp("owner", "lab", fmt.Sprintf("site%d", i), Config{Kind: "static", Path: t.TempDir()}, true); err != nil {
				t.Fatal(err)
			}
		}
		free, err := db.FreePorts("lab")
		if err != nil {
			t.Fatal(err)
		}
		if len(free) != BlockSize {
			t.Errorf("%d static sites leave %d of %d process slots free", BlockSize, len(free), BlockSize)
		}
		if err := db.ConfigureApp("owner", "lab", "worker", Config{Kind: "process", Probe: "process", Path: "/bin/true"}, true); err != nil {
			t.Errorf("first process configuration refused: %v", err)
		}
	})
	t.Run("transfer", func(t *testing.T) {
		db := newDB(t)
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		must(db.ConfigureApp("owner", "lab", "site", Config{Kind: "static", Path: t.TempDir()}, true))
		must(db.SavePage("owner", PageKey{Scope: "lab/site", Status: 404}, Page{Template: "<h1>Missing page</h1>"}))
		must(db.SavePolicy("owner", "lab/site", `{"paths":["prefix:/hidden"]}`))
		export, err := db.Export("owner", "lab")
		must(err)
		export.Key = "copy"
		_, err = db.Import("owner", export)
		must(err)
		pages, err := db.Pages()
		must(err)
		rules, err := db.Policies()
		must(err)
		if pages[PageKey{Scope: "copy/site", Status: 404}].Template == "" {
			t.Error("application error page missing after transfer")
		}
		if rules["copy/site"] == "" {
			t.Error("application policy missing after transfer")
		}
	})
}
