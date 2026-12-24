package database

import (
	"crypto/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestEngineValidationAndDSN(t *testing.T) {
	password := rand.Text()
	sqlserver := Target{Profile: state.Database{Key: "orders", Engine: "sqlserver", Host: "db.example.test", Port: 1433, Database: "orders", User: "tester"}, Password: password}
	if !sqlserver.valid() {
		t.Fatal("valid SQL Server profile rejected")
	}
	driver, dsn, err := sqlserver.networkDSN()
	if err != nil || driver != "sqlserver" {
		t.Fatal("SQL Server DSN", driver, err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("invalid SQL Server URL", err)
	}
	q := u.Query()
	if q.Get("database") != "orders" || q.Get("encrypt") != "true" || q.Get("TrustServerCertificate") != "false" || q.Get("tlsmin") != "1.2" || u.User.Username() != "tester" {
		t.Fatal("unexpected SQL Server DSN", dsn)
	}
	if got, _ := u.User.Password(); got != password {
		t.Fatal("SQL Server password lost")
	}
	sqlserver.Profile.Host, sqlserver.Profile.LocalPlaintext = "127.0.0.1", true
	_, dsn, err = sqlserver.networkDSN()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ = url.Parse(dsn); u.Query().Get("encrypt") != "disable" {
		t.Fatal("SQL Server loopback plaintext not explicit")
	}
	sqlserver.Profile.Host = "db.example.test"
	if sqlserver.valid() {
		t.Fatal("non-loopback SQL Server plaintext accepted")
	}

	oracle := Target{Profile: state.Database{Key: "billing", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "APP_OWNER"}, Password: password}
	if !oracle.valid() {
		t.Fatal("valid Oracle profile rejected")
	}
	driver, dsn, err = oracle.networkDSN()
	if err != nil || driver != "oracle" {
		t.Fatal("Oracle DSN", driver, err)
	}
	u, err = url.Parse(dsn)
	if err != nil {
		t.Fatal("invalid Oracle URL", err)
	}
	if q = u.Query(); q.Get("SSL") != "true" || q.Get("SSL VERIFY") != "true" || q.Get("CONNECT TIMEOUT") != "5" || u.Path != "/freepdb1" {
		t.Fatal("unexpected Oracle DSN", dsn)
	}
	if got, _ := u.User.Password(); got != password {
		t.Fatal("Oracle password lost")
	}
	oracle.Profile.Host, oracle.Profile.LocalPlaintext = "127.0.0.1", true
	_, dsn, err = oracle.networkDSN()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ = url.Parse(dsn); u.Query().Get("SSL") != "" {
		t.Fatal("Oracle loopback plaintext enabled TLS")
	}
	oracle.Profile.Host = "db.example.test"
	if oracle.valid() {
		t.Fatal("non-loopback Oracle plaintext accepted")
	}
	oracle.Profile.LocalPlaintext = false
	sqlserver.Profile.LocalPlaintext = false
	for _, profile := range []state.Database{
		{Key: "bad", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "bad service", User: "tester"},
		{Key: "bad", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "bad user"},
		{Key: "bad", Engine: "unsupported", Host: "db.example.test", Port: 1, Database: "db", User: "tester"},
	} {
		if (Target{Profile: profile, Password: password}).valid() {
			t.Fatal("invalid profile accepted", profile)
		}
	}
	// Password is required for network engines.
	if (Target{Profile: oracle.Profile}).valid() || (Target{Profile: sqlserver.Profile}).valid() {
		t.Fatal("missing password accepted")
	}
}

func readOnlySafe(text string) bool {
	tokens, _ := statementTokens(text, "sqlserver")
	return len(tokens) > 0 && safeTokens(tokens)
}

func TestReadOnlyStatementGuard(t *testing.T) {
	for _, statement := range []string{
		"SELECT 'delete from example' AS label -- update example",
		"WITH sample AS (SELECT 1 AS n) SELECT n FROM sample",
		"SELECT [delete] FROM example",
		`SELECT "UPDATE" FROM example`,
		"SELECT /* DELETE FROM example */ 1",
	} {
		if !readOnlySafe(statement) {
			t.Fatal("safe read-only statement rejected", statement)
		}
	}
	for _, engine := range []string{"mysql", "mariadb", "sqlite"} {
		tokens, _ := statementTokens("SELECT `delete` FROM `update`", engine)
		if len(tokens) == 0 || !safeTokens(tokens) {
			t.Fatalf("%s rejected backtick-quoted identifier: %v", engine, tokens)
		}
	}
	for _, statement := range []string{
		"WITH sample AS (SELECT 1) DELETE FROM example",
		"SELECT * INTO copy FROM example",
		"SELECT * FROM example FOR UPDATE",
		"UPDATE example SET label='x'",
		"SELECT 1; DROP TABLE example",
		"EXEC sp_executesql",
		"SELECT * FROM OPENROWSET('SQLNCLI','x','SELECT 1')",
	} {
		if readOnlySafe(statement) {
			t.Fatal("write-capable statement accepted", statement)
		}
	}
}

func TestNativeFormattingHelpers(t *testing.T) {
	if got := sqlServerServer("db.example.test", 1433); got != "db.example.test,1433" {
		t.Fatal(got)
	}
	if got := sqlServerServer("::1", 1433); got != "[::1],1433" {
		t.Fatal(got)
	}
	if got := adoValue("pass;word"); got != `"pass;word"` {
		t.Fatal(got)
	}
	if got := adoValue(`pass"word`); got != `"pass""word"` {
		t.Fatal(got)
	}
	conn := sqlServerConnectionString(state.Database{Host: "db.example.test", Port: 1433, Database: "app", User: "tester"}, `p;a"ss`)
	if !strings.Contains(conn, "Encrypt=true") || !strings.Contains(conn, "TrustServerCertificate=false") || !strings.Contains(conn, `Password="p;a""ss"`) {
		t.Fatal(conn)
	}
	plain := sqlServerConnectionString(state.Database{Host: "127.0.0.1", Port: 1433, Database: "app", User: "tester", LocalPlaintext: true}, "secret")
	if !strings.Contains(plain, "Encrypt=false") {
		t.Fatal(plain)
	}
	tls := oracleTNS(state.Database{Host: "db.example.test", Port: 1521, Database: "freepdb1"})
	if !strings.Contains(tls, "PROTOCOL=TCPS") || !strings.Contains(tls, "SSL_SERVER_DN_MATCH=TRUE") {
		t.Fatal(tls)
	}
	clear := oracleTNS(state.Database{Host: "127.0.0.1", Port: 1521, Database: "freepdb1", LocalPlaintext: true})
	if !strings.Contains(clear, "PROTOCOL=TCP") || strings.Contains(clear, "SSL_SERVER_DN_MATCH") {
		t.Fatal(clear)
	}
	if got, err := oracleParam("/tmp/a b"); err != nil || got != `"/tmp/a b"` {
		t.Fatal(got, err)
	}
	if _, err := oracleParam(`/tmp/a"b`); err == nil {
		t.Fatal("unsafe Oracle path accepted")
	}
}
