package database

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMissingClientAndDestination(t *testing.T) {
	t.Setenv("NEOSCO_PG_DUMP", "relative")
	t.Setenv("NEOSCO_PG_RESTORE", "relative")
	missing := MissingTools("postgres")
	if len(missing) != 2 || !strings.Contains(missing[0], "NEOSCO_PG_DUMP") || !strings.Contains(missing[1], "NEOSCO_PG_RESTORE") {
		t.Fatal(missing)
	}
	t.Setenv("NEOSCO_MSSQL_SCRIPTER", "relative")
	t.Setenv("NEOSCO_SQLCMD", "relative")
	missing = MissingTools("sqlserver")
	if len(missing) != 2 || !strings.Contains(missing[0], "NEOSCO_MSSQL_SCRIPTER") || !strings.Contains(missing[1], "NEOSCO_SQLCMD") {
		t.Fatal(missing)
	}
	t.Setenv("NEOSCO_EXP", "relative")
	t.Setenv("NEOSCO_IMP", "relative")
	missing = MissingTools("oracle")
	if len(missing) != 2 || !strings.Contains(missing[0], "NEOSCO_EXP") || !strings.Contains(missing[1], "NEOSCO_IMP") {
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
		t.Skip("uses POSIX fixture executables")
	}
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	if err := os.MkdirAll(tools, 0700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.log")
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'" }
	script := fmt.Sprintf(`#!/bin/sh
name=$(basename "$0")
{
  echo "TOOL=$name"
  for arg in "$@"; do echo "ARG=$arg"; done
  echo "PRIVATE=${NEOSCO_PRIVATE:+leaked}"
  echo "PGPASS=${PGPASSFILE:+yes}"
  echo "SQLCMDPASSWORD=${SQLCMDPASSWORD:+yes}"
  echo "SCRIPTER=${MSSQL_SCRIPTER_CONNECTION_STRING:+yes}"
  case "${MSSQL_SCRIPTER_CONNECTION_STRING:-}" in
    *";Encrypt=false;"*) echo "SCRIPTER_ENCRYPT=false" ;;
    *";Encrypt=true;"*) echo "SCRIPTER_ENCRYPT=true" ;;
  esac
  echo "TNSADMIN=${TNS_ADMIN:+yes}"
  if [ -n "${TNS_ADMIN:-}" ]; then
    echo "TNS=$(tr '\n' ' ' < "$TNS_ADMIN/tnsnames.ora")"
  fi
} >> %s
case "$name" in
  pg_dump)
    test -s "$PGPASSFILE" || exit 7
    echo "logical backup"
    ;;
  pg_restore)
    test -s "$PGPASSFILE" || exit 7
    cat >/dev/null
    ;;
  mysqldump|mariadb-dump)
    case "$1" in --defaults-file=*) test -s "${1#*=}" || exit 2 ;; *) exit 2 ;; esac
    echo "logical backup"
    ;;
  mysql|mariadb)
    case "$1" in --defaults-file=*) test -s "${1#*=}" || exit 2 ;; *) exit 2 ;; esac
    cat >/dev/null
    ;;
  mssql-scripter)
    test -n "$MSSQL_SCRIPTER_CONNECTION_STRING" || exit 6
    echo "logical backup"
    ;;
  sqlcmd)
    test -n "$SQLCMDPASSWORD" || exit 8
    cat >/dev/null
    ;;
  exp)
    par=${1#*=}
    test -s "$par" || exit 9
    test -s "$TNS_ADMIN/tnsnames.ora" || exit 10
    test -s "$TNS_ADMIN/sqlnet.ora" || exit 11
    grep -q '^userid=.*@NEOSCO$' "$par" || exit 12
    file=$(sed -n 's/^file=//p' "$par" | tr -d '"')
    test -n "$file" || exit 13
    echo "oracle dump" > "$file"
    ;;
  imp)
    par=${1#*=}
    test -s "$par" || exit 14
    test -s "$TNS_ADMIN/tnsnames.ora" || exit 15
    file=$(sed -n 's/^file=//p' "$par" | tr -d '"')
    test -s "$file" || exit 16
    ;;
  *) exit 17 ;;
esac
`, quote(logPath))
	for _, name := range []string{"pg_dump", "pg_restore", "mysqldump", "mysql", "mariadb-dump", "mariadb", "mssql-scripter", "sqlcmd", "exp", "imp"} {
		path := filepath.Join(tools, name)
		if err := os.WriteFile(path, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(toolVariable(name), path)
	}
	private := rand.Text()
	t.Setenv("NEOSCO_PRIVATE", private)
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	exercise := func(t *testing.T, target Target, required, forbidden []string) {
		t.Helper()
		stage, err := os.MkdirTemp(dir, "stage-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(stage)
		raw := filepath.Join(stage, "snapshot.db")
		if err := target.nativeBackup(t.Context(), stage, raw); err != nil {
			t.Fatal("backup client", err)
		}
		backupLog := read()
		if err := os.Remove(logPath); err != nil {
			t.Fatal(err)
		}
		if err := target.nativeRestore(t.Context(), stage, raw); err != nil {
			t.Fatal("restore client", err)
		}
		log := backupLog + read()
		if strings.Contains(log, target.Password) || strings.Contains(log, private) {
			t.Fatal("credential or private environment leaked to client arguments")
		}
		if !strings.Contains(log, "TOOL=") {
			t.Fatal("missing fixture log", log)
		}
		for _, needle := range required {
			if !strings.Contains(log, needle) {
				t.Fatal("missing client detail", needle, log)
			}
		}
		for _, needle := range forbidden {
			if strings.Contains(log, needle) {
				t.Fatal("unexpected client detail", needle, log)
			}
		}
	}
	for _, engine := range []string{"postgres", "mysql", "mariadb", "sqlserver", "oracle"} {
		target := Target{Profile: state.Database{Key: "example", Engine: engine, Host: "db.example.test", Port: 1234, Database: "demo", User: "tester"}, Password: rand.Text()}
		if engine == "oracle" {
			target.Profile.Database = "freepdb1"
		}
		var required, forbidden []string
		switch engine {
		case "postgres":
			required = []string{"PGPASS=yes"}
			forbidden = []string{"--skip-ssl"}
		case "mysql":
			required = []string{"ARG=--ssl-mode=VERIFY_IDENTITY"}
			forbidden = []string{"ARG=--ssl-mode=DISABLED"}
		case "mariadb":
			required = []string{"ARG=--ssl-verify-server-cert"}
			forbidden = []string{"ARG=--skip-ssl"}
		case "sqlserver":
			required = []string{"SQLCMDPASSWORD=yes", "SCRIPTER=yes", "SCRIPTER_ENCRYPT=true", "ARG=-N", "ARG=m"}
			forbidden = []string{"ARG=-C"}
		case "oracle":
			required = []string{"TNSADMIN=yes", "PROTOCOL=TCPS", "SSL_SERVER_DN_MATCH=TRUE"}
		}
		exercise(t, target, required, forbidden)
	}
	// Explicit loopback plaintext must be limited to loopback and select the
	// matching native client security mode.
	for _, engine := range []string{"sqlserver", "oracle"} {
		target := Target{Profile: state.Database{Key: "example", Engine: engine, Host: "127.0.0.1", Port: 1234, Database: "demo", User: "tester", LocalPlaintext: true}, Password: rand.Text()}
		if engine == "oracle" {
			target.Profile.Database = "freepdb1"
		}
		var required, forbidden []string
		if engine == "sqlserver" {
			required = []string{"SCRIPTER_ENCRYPT=false", "ARG=-N", "ARG=o"}
			forbidden = []string{"ARG=m", "ARG=-C"}
		} else {
			required = []string{"TNSADMIN=yes", "PROTOCOL=TCP"}
			forbidden = []string{"SSL_SERVER_DN_MATCH="}
		}
		exercise(t, target, required, forbidden)
	}
}

func TestOraclePasswordWithQuoteRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX fixture executable")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "exp")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEOSCO_EXP", tool)
	target := Target{Profile: state.Database{Key: "example", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "tester"}, Password: `bad"password`}
	if err := target.nativeBackup(t.Context(), dir, filepath.Join(dir, "snapshot.dmp")); err != ErrNative {
		t.Fatal("Oracle parfile injection accepted", err)
	}
}

func TestOracleSchemaDestination(t *testing.T) {
	target := Target{Path: filepath.Join(t.TempDir(), "data.db"), Profile: state.Database{
		Key: "orders", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "pdb", User: "ORDERS",
	}, Password: rand.Text()}
	snapshot := state.Snapshot{ID: rand.Text(), Destination: target.destination(), Size: 1}
	target.Password = rand.Text()
	if target.destination() != snapshot.Destination {
		t.Fatal("rotating credentials changed the destination")
	}
	target.Profile.User = "orders"
	if !target.matchesDestination(snapshot.Destination) {
		t.Fatal("unquoted schema owner changed with case")
	}
	const legacy = "27d6791f0c1421757d33ff390f652302143b6d4f02b7cf7666de10581170bcab"
	if !target.matchesDestination(legacy) {
		t.Fatal("original service-only backup rejected")
	}
	target.Profile.Database = "other"
	if target.matchesDestination(legacy) || target.matchesDestination(snapshot.Destination) {
		t.Fatal("different Oracle service accepted")
	}
	target.Profile.Database = "pdb"
	target.Profile.User = "OTHER"
	if err := target.Restore(t.Context(), snapshot, ""); err != ErrDestination {
		t.Fatalf("changed Oracle schema passed the destination check: %v", err)
	}
}
