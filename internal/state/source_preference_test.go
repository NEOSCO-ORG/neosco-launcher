package state

import (
	"crypto/rand"
	"path/filepath"
	"testing"
)

func TestPreferredSource(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	db, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	if _, err = db.CreateEnvironment("owner", "lab", "Test"); err != nil {
		t.Fatal(err)
	}
	token := rand.Text()
	for _, src := range []Source{{Name: "first", URL: "https://first.test"}, {Name: "other", URL: "https://other.test", Repository: "direct", Preferred: true}, {Name: "first", URL: "https://first.test"}} {
		if err = db.ConfigureSource("owner", "lab", src, token); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.ConfigureSource("owner", "lab", Source{Name: "first", URL: "https://changed.test", Preferred: true}, rand.Text()); err != ErrDuplicate {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	src, value, err := db.SourceCredential("lab", "")
	if err != nil || value != token || src.Repository != "direct" || src.Name != "other" || !src.Preferred {
		t.Fatal("lost default source", err)
	}
	list, err := db.Sources("lab")
	if err != nil || len(list) != 2 || list[0] != src || list[1].Preferred {
		t.Fatal("default not unique", err)
	}
}
