package database

import (
	"bytes"
	"crypto/rand"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMissingClientAndDestination(t *testing.T) {
	t.Setenv("NEOSCO_PG_DUMP", "relative")
	t.Setenv("NEOSCO_PG_RESTORE", "relative")
	missing := MissingTools("postgres")
	if len(missing) != 2 || !strings.Contains(missing[0], "NEOSCO_PG_DUMP") || !strings.Contains(missing[1], "NEOSCO_PG_RESTORE") {
		t.Fatal(missing)
	}
	target := Target{Path: filepath.Join(t.TempDir(), "data.db"), Profile: state.Database{Key: "example", Engine: "postgres", Host: "db.example.test", Port: 5432, Database: "demo", User: "tester"}, Password: rand.Text()}
	snapshot := state.Snapshot{ID: rand.Text(), Destination: target.destination(), Size: 1}
	target.Profile.Database = "other"
	if err := target.Restore(t.Context(), snapshot, ""); err != ErrDestination {
		t.Fatal(err)
	}
}
func TestIsolatedNativeClient(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fixture executable")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "example client")
	if err := os.WriteFile(path, []byte(`#!/bin/sh
test -z "$NEOSCO_PRIVATE" || exit 1
echo "$@"
case "$1" in
--defaults-file=*) test -s "${1#*=}" || exit 2 ;;
*) test -s "$PGPASSFILE" || exit 3 ;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_PRIVATE", rand.Text())
	for _, engine := range []string{"postgres", "mysql", "mariadb"} {
		target := Target{Profile: state.Database{Key: "example", Engine: engine, Host: "db.example.test", Port: 1234, Database: "demo", User: "tester"}, Password: rand.Text()}
		t.Setenv(toolVariable(utility(engine, false)), path)
		var args bytes.Buffer
		if err := target.native(t.Context(), filepath.Join(dir, "temporary"), nil, &args); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(args.String(), target.Password) || strings.Contains(args.String(), "--skip-ssl") || strings.Contains(args.String(), "DISABLED") {
			t.Fatal("unsafe client arguments")
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 {
			t.Fatal("credential file left behind")
		}
	}
}
