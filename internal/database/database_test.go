package database

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestManagedSQLite(t *testing.T) {
	target := Target{Profile: state.Database{Key: "storage", Engine: "sqlite"}, Path: filepath.Join(t.TempDir(), "space #1", "data.db")}
	exercise(t, target)
	if err := target.Check(t.Context(), true); err != state.ErrDuplicate {
		t.Fatal("overwrote an existing database")
	}
	for _, sql := range []string{"ATTACH DATABASE 'other' AS copy", "PRAGMA query_only=0", "VACUUM INTO 'other'", "SELECT 1; DELETE FROM example"} {
		if _, err := target.Run(t.Context(), Query{SQL: sql, Write: true}); err != state.ErrInvalid {
			t.Fatal("unexpected statement accepted")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := target.Run(ctx, Query{SQL: `WITH RECURSIVE count(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM count) SELECT sum(n) FROM count`})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("query cancellation failed", err)
	}
}

// Only run against an empty disposable database. The test creates and drops a table.
func TestDisposableDatabase(t *testing.T) {
	engine := os.Getenv("NEOSCO_TEST_DATABASE_ENGINE")
	if engine == "" {
		t.Skip("no disposable database configured")
	}
	port, err := strconv.Atoi(os.Getenv("NEOSCO_TEST_DATABASE_PORT"))
	if err != nil {
		t.Fatal("missing port")
	}
	name, user := os.Getenv("NEOSCO_TEST_DATABASE_NAME"), os.Getenv("NEOSCO_TEST_DATABASE_USER")
	if name == "" {
		name = "testdb"
	}
	if user == "" {
		user = "tester"
	}
	exercise(t, Target{Path: filepath.Join(t.TempDir(), "data.db"), Profile: state.Database{Engine: engine, Key: "test", Host: "127.0.0.1", LocalPlaintext: true, Port: port, Database: name, User: user}, Password: os.Getenv("NEOSCO_TEST_DATABASE_PASSWORD")})
}

func exercise(t *testing.T, target Target) {
	t.Helper()
	ctx := t.Context()
	if err := target.Check(ctx, true); err != nil {
		t.Fatal(err)
	}
	run := func(sql string, write bool) Result {
		t.Helper()
		result, err := target.Run(ctx, Query{SQL: sql, Write: write, Limit: 1})
		if err != nil {
			t.Fatal("query failed", err)
		}
		return result
	}
	run("CREATE TABLE example (id INTEGER, label VARCHAR(64))", true)
	defer run("DROP TABLE example", true)
	label := rand.Text()
	run("INSERT INTO example VALUES (1,'"+label+"')", true)
	run("INSERT INTO example VALUES (2,NULL)", true)
	if _, err := target.Run(ctx, Query{SQL: "DELETE FROM example"}); err != ErrReadOnly {
		t.Fatal("write without explicit mode")
	}
	if _, err := target.Run(ctx, Query{SQL: "WITH sample AS (SELECT 1) DELETE FROM example"}); err == nil {
		t.Fatal("read-only transaction wrote data")
	}
	r := run("SELECT * FROM example ORDER BY id", false)
	if len(r.Rows) != 1 || !r.Truncated || *r.Rows[0][1] != label {
		t.Fatal("query results")
	}
	if r = run("SELECT label FROM example WHERE id=2", false); len(r.Rows) != 1 || r.Rows[0][0] != nil {
		t.Fatal("lost null")
	}
	if schema, err := target.Schema(ctx); err != nil || len(schema.Rows) < 2 {
		t.Fatal("schema inspection", err)
	}

	if target.Profile.Engine != "sqlite" && os.Getenv("NEOSCO_TEST_NATIVE_BACKUP") == "1" {
		pass := rand.Text()
		item, err := target.Backup(ctx, pass)
		if err != nil {
			t.Fatal("native backup", err)
		}
		if err = target.Restore(ctx, item, pass); err != ErrDestination {
			t.Fatal("nonempty destination", err)
		}
		run("DROP TABLE example", true)
		if err = target.Restore(ctx, item, pass); err != nil {
			t.Fatal("native restore", err)
		}
		rows := run("SELECT label FROM example WHERE id=1", false)
		if len(rows.Rows) != 1 || *rows.Rows[0][0] != label {
			t.Fatal("restored data mismatch")
		}
	}
}

func TestActionableDatabaseErrors(t *testing.T) {
	if connectionFailure(errors.New("connection: server refused TLS connection")) != ErrTLS || connectionFailure(errors.New("unknown private detail")) != ErrConnect {
		t.Fatal("unexpected connection guidance")
	}
	if _, err := (Target{}).Run(t.Context(), Query{SQL: "DELETE FROM inventory"}); err != ErrReadOnly {
		t.Fatalf("expected a blocked write, got %v", err)
	}
}

func TestSQLiteCheckCleansUpFileOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	target := Target{Profile: state.Database{Key: "fresh", Engine: "sqlite"}, Path: path}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := target.Check(ctx, true); err == nil {
		t.Fatal("expected cancelled check to fail")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected failed create to remove sqlite file, stat err=%v", err)
	}
}
