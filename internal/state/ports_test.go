package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCustomPortPlan(t *testing.T) {
	dir := t.TempDir() + "/state"
	t.Setenv("NEOSCO_PORT_START", "31000")
	t.Setenv("NEOSCO_PORT_END", "31009")
	for _, invalid := range []string{"", "0", "-1", "ten", "6", "65536"} {
		t.Setenv("NEOSCO_BLOCK_SIZE", invalid)
		if db, err := Open(dir, ""); err == nil {
			db.Close()
			t.Fatalf("accepted %q", invalid)
		}
	}
	t.Setenv("NEOSCO_BLOCK_SIZE", "3")
	if db, err := Open(dir, "31003"); err == nil {
		db.Close()
		t.Fatal("admin outside block zero")
	}
	db, err := Open(dir, "31002")
	if err != nil {
		t.Fatal(err)
	}
	e, err := db.CreateEnvironment("owner", "lab", "Lab")
	if err != nil || e.Port != 31003 {
		t.Fatal(e, err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_BLOCK_SIZE", "invalid")
	db, err = Open(dir, "20000")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if p, err := db.Port(); err != nil || p != 31002 || db.Ports() != (PortPlan{31000, 31009, 3}) {
		t.Fatal(p, db.Ports(), err)
	}
	for _, port := range []int{31000, 31004, 31009, 31012} {
		if err = db.MoveEnvironment("owner", "lab", port); err != ErrPortBlock {
			t.Fatal(port, err)
		}
	}
	if err = db.MoveEnvironment("owner", "lab", 31006); err != nil {
		t.Fatal(err)
	}
	if free, err := db.FreePorts("lab"); err != nil || !slices.Equal(free, []int{31006, 31007, 31008}) {
		t.Fatal(free, err)
	}
	if e, err = db.CreateEnvironment("owner", "two", "Two"); err != nil || e.Port != 31003 {
		t.Fatal(e, err)
	}
	if _, err = db.CreateEnvironment("owner", "three", "Three"); err != ErrNoPorts {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		err = db.ConfigureApp("owner", "lab", fmt.Sprintf("p%d", i), Config{Kind: "process", Path: "/bin/true", Probe: "process"}, true)
		if i < 3 && err != nil || i == 3 && err != ErrNoPorts {
			t.Fatal(i, err)
		}
	}
	r := Route{Environment: "lab", App: "p0", Alias: "p0", Port: 31009}
	if err = db.SetRoute("owner", r); err != ErrInvalid {
		t.Fatal(err)
	}
	r.Port = 20000
	if err = db.SetRoute("owner", r); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradePopulatedPortPlan(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 44; i++ {
		ddl, err := migrations.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(ddl)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(fmt.Sprintf(`PRAGMA application_id=%d; PRAGMA user_version=44;
 INSERT INTO settings(id,admin_port,log_level,update_interval_hours) VALUES(1,20012,'debug',12);
 INSERT INTO environments(key,name,port,group_label) VALUES('lab','Lab',29984,'Test');
 INSERT INTO applications(environment,key,desired,port) VALUES('lab','api','{"kind":"process"}',29984);
 UPDATE routing SET dedicated_port=8911,domain='api.example.test' WHERE app='api';`, applicationID)); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_PORT_START", "31000")
	store, err := Open(dir, "31001")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if p, err := store.Port(); err != nil || p != 20012 || store.Ports() != DefaultPortPlan() {
		t.Fatal(p, err)
	}
	if level, err := store.LogLevel(); err != nil || level != "debug" {
		t.Fatal(level, err)
	}
	if env, err := store.Environments(); err != nil || len(env) != 1 || env[0].Group != "Test" || env[0].Port != 29984 {
		t.Fatal(env, err)
	}
	if routes, err := store.Routes(); err != nil || len(routes) != 2 || routes[1].Port != 8911 || routes[1].Domain != "api.example.test" {
		t.Fatal(routes, err)
	}
	if free, err := store.FreePorts("lab"); err != nil || len(free) != 15 || free[0] != 29985 {
		t.Fatal(free, err)
	}
}
