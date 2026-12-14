package state

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestStateIsExclusiveAndPersistent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	s, err := Open(dir, "20008")
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(dir, ""); err == nil {
		other.Close()
		t.Fatal("second owner allowed")
	}
	if a, err := s.Admin(); err != nil || a != nil {
		t.Fatal("unexpected initial account")
	}
	a := Account{"alex", []byte{1}, []byte{2}}
	if err = s.Claim(a); err != nil {
		t.Fatal(err)
	}
	if err = s.Claim(a); err == nil {
		t.Fatal("claimed twice")
	}
	e, err := s.CreateEnvironment("alex", "blue", "Blue")
	if err != nil || e.Port != 20016 {
		t.Fatal(e, err)
	}
	if _, err = s.CreateEnvironment("alex", "blue", "Duplicate"); !errors.Is(err, ErrDuplicate) {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, "invalid after first run")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if port, err := s.Port(); err != nil || port != 20008 {
		t.Fatal(port, err)
	}
	admin, err := s.Admin()
	if err != nil || admin == nil || admin.Username != "alex" {
		t.Fatal("account not retained")
	}
	items, err := s.Environments()
	if err != nil || len(items) != 1 || items[0] != e {
		t.Fatal(items, err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if e, err = s.CreateEnvironment("alex", "green", "Green"); err != nil || e.Port != 20032 {
		t.Fatal(e, err)
	}
	var mode string
	if err = s.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatal(mode, err)
	}
}

func TestRejectUnrecognizedDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("CREATE TABLE unrelated (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir, ""); err == nil {
		s.Close()
		t.Fatal("accepted unrelated database")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("modified unrelated database")
	}
}

func TestInvalidSeedDoesNotPreventRetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if s, err := Open(dir, "20016"); err == nil {
		s.Close()
		t.Fatal("accepted application port")
	}
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, err := s.Port(); err != nil || p != 20000 {
		t.Fatal(p, err)
	}
}

func TestUpgradeAndAtomicGrants(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(schema + fmt.Sprintf(`
 PRAGMA application_id=%d; PRAGMA user_version=1;
 INSERT INTO settings VALUES(1,20009);
 INSERT INTO administrator VALUES(1,'original',x'01',x'02');
 INSERT INTO environments(key,name,port) VALUES('lab','Lab',20016);`, applicationID))
	if err != nil {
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
	a, u, err := s.Lookup("original")
	if err != nil || !u.Global || !bytes.Equal(a.Salt, []byte{1}) || !bytes.Equal(a.Hash, []byte{2}) {
		t.Fatal("lost administrator")
	}
	if p, err := s.Port(); err != nil || p != 20009 {
		t.Fatal("lost port")
	}
	dev := Identity{Username: "dev", Roles: map[string]string{"lab": "operator"}}
	if err = s.ConfigureUser("original", dev, &a, true); err != nil {
		t.Fatal(err)
	}
	dev.Roles = map[string]string{"missing": "admin"}
	if err = s.ConfigureUser("original", dev, nil, false); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	_, u, err = s.Lookup("dev")
	events, e := s.Audit()
	if err != nil || e != nil || len(events) != 1 || u.Role("lab") != "operator" || u.Revision != 1 {
		t.Fatal("partial update persisted")
	}
}
