package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/url"
	"slices"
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

func TestOracleAlternativeQuoting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sql    string
		tokens []string
	}{
		{
			name:   "brackets",
			sql:    "SELECT q'[delete from example]' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "parens_upper_Q",
			sql:    "SELECT Q'(update example set x=1)' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "braces",
			sql:    "SELECT q'{drop table example}' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "angle_brackets",
			sql:    "SELECT q'<insert into example>' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "self_closing_bang",
			sql:    "SELECT q'!delete's update!' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "national_prefixes",
			sql:    "SELECT nq'[a'b]', nQ'(c'd)', Nq'{e'f}', NQ'<g'h>' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "embedded_quotes_empty_and_repeated_closing",
			sql:    "SELECT q'[MARKER']', q'[]', q'[a]]', q'[a;b--c/*d]' FROM dual",
			tokens: []string{"SELECT", "FROM", "DUAL"},
		},
		{
			name:   "identifiers_not_mistaken_for_prefix",
			sql:    "SELECT q, nq, column_name, seq'literal' FROM dual",
			tokens: []string{"SELECT", "Q", "NQ", "COLUMN_NAME", "SEQ", "FROM", "DUAL"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens, _ := statementTokens(tc.sql, "oracle")
			if !slices.Equal(tokens, tc.tokens) {
				t.Fatalf("statementTokens(%q) = %v, want %v", tc.sql, tokens, tc.tokens)
			}
			if !safeTokens(tokens) {
				t.Fatalf("safeTokens(%v) = false, want true", tokens)
			}
		})
	}

	for _, malformed := range []string{
		"SELECT q'[unterminated FROM dual",
		"SELECT q'[missing closing quote]",
		"SELECT q'[' FROM dual",
		"SELECT q'",
		"SELECT nq'",
		"SELECT q' space ' FROM dual",
		"SELECT q'\nnewline\n' FROM dual",
		"SELECT q'\ttab\t' FROM dual",
		"SELECT q'\rreturn\r' FROM dual",
		"SELECT q'\x00nul\x00' FROM dual",
		"SELECT q'éutf8é' FROM dual",
		"q'[leading literal]'",
		"SELECT 1 FROM dual; q'[trailing]'",
	} {
		if tokens, trimmed := statementTokens(malformed, "oracle"); tokens != nil || trimmed != "" {
			t.Fatalf("malformed Oracle literal %q accepted as tokens=%v trimmed=%q", malformed, tokens, trimmed)
		}
	}

	oracle := Target{
		Profile:  state.Database{Key: "billing", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "APP_OWNER"},
		Password: rand.Text(),
	}
	for _, bypassSQL := range []string{
		"SELECT q'[MARKER']' FROM example FOR UPDATE -- '",
		"SELECT Q'(MARKER')' FROM example FOR UPDATE -- '",
		"SELECT q'{MARKER'}' FROM example FOR UPDATE -- '",
		"SELECT q'<MARKER'>' FROM example FOR UPDATE -- '",
		"SELECT q'!MARKER'!' FROM example FOR UPDATE -- '",
		"SELECT nq'[MARKER']' FROM example FOR UPDATE -- '",
	} {
		tokens, _ := statementTokens(bypassSQL, "oracle")
		if !slices.Contains(tokens, "FOR") || !slices.Contains(tokens, "UPDATE") {
			t.Fatalf("statementTokens(%q) = %v, expected FOR and UPDATE", bypassSQL, tokens)
		}
		if safeTokens(tokens) {
			t.Fatalf("safeTokens(%v) = true for %q, want false", tokens, bypassSQL)
		}
		if _, err := oracle.Run(t.Context(), Query{SQL: bypassSQL}); err != state.ErrInvalid {
			t.Fatalf("Target.Run(%q) err = %v, want %v", bypassSQL, err, state.ErrInvalid)
		}
	}

	// Non-Oracle engines must not treat q'[...]' as Oracle alternative quoting.
	for _, engine := range []string{"sqlite", "postgres", "mysql", "mariadb", "sqlserver"} {
		tokens, _ := statementTokens("SELECT q'[abc]' FROM dual", engine)
		if !slices.Equal(tokens, []string{"SELECT", "Q", "FROM", "DUAL"}) {
			t.Fatalf("non-oracle engine %s changed quoting behavior: %v", engine, tokens)
		}
	}
}

type fakeOracleRecorder struct {
	beginReadOnly bool
	execs         []string
	queries       []string
	committed     bool
	rolledBack    bool
	failSetRO     bool
}

type fakeOracleConnector struct {
	rec *fakeOracleRecorder
}

func (c fakeOracleConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeOracleConn{rec: c.rec}, nil
}

func (c fakeOracleConnector) Driver() driver.Driver { return nil }

type fakeOracleConn struct {
	rec *fakeOracleRecorder
}

func (c *fakeOracleConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *fakeOracleConn) Close() error                        { return nil }
func (c *fakeOracleConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (c *fakeOracleConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly {
		return nil, errors.New("readonly transaction is not supported")
	}
	c.rec.beginReadOnly = opts.ReadOnly
	return &fakeOracleTx{rec: c.rec}, nil
}
func (c *fakeOracleConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.rec.execs = append(c.rec.execs, query)
	if c.rec.failSetRO && query == "SET TRANSACTION READ ONLY" {
		return nil, errors.New("failed to set read-only")
	}
	return driver.RowsAffected(1), nil
}
func (c *fakeOracleConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.rec.queries = append(c.rec.queries, query)
	return &fakeOracleRows{}, nil
}

type fakeOracleTx struct {
	rec *fakeOracleRecorder
}

func (tx *fakeOracleTx) Commit() error {
	tx.rec.committed = true
	return nil
}

func (tx *fakeOracleTx) Rollback() error {
	tx.rec.rolledBack = true
	return nil
}

type fakeOracleRows struct {
	done bool
}

func (r *fakeOracleRows) Columns() []string { return []string{"N"} }
func (r *fakeOracleRows) Close() error      { return nil }
func (r *fakeOracleRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = int64(1)
	return nil
}

func TestOracleReadOnlyTransaction(t *testing.T) {
	origOpen := openSQL
	t.Cleanup(func() { openSQL = origOpen })

	oracle := Target{
		Profile:  state.Database{Key: "billing", Engine: "oracle", Host: "db.example.test", Port: 1521, Database: "freepdb1", User: "APP_OWNER"},
		Password: rand.Text(),
	}

	t.Run("read_only_executes_set_transaction", func(t *testing.T) {
		rec := &fakeOracleRecorder{}
		openSQL = func(driverName, _ string) (*sql.DB, error) {
			if driverName != "oracle" {
				t.Fatalf("unexpected driver %q", driverName)
			}
			return sql.OpenDB(fakeOracleConnector{rec: rec}), nil
		}
		res, err := oracle.Run(t.Context(), Query{SQL: "SELECT 1 FROM DUAL"})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if len(res.Rows) != 1 || res.Rows[0][0] == nil || *res.Rows[0][0] != "1" {
			t.Fatalf("unexpected rows: %+v", res.Rows)
		}
		if !slices.Equal(rec.execs, []string{"SET TRANSACTION READ ONLY"}) {
			t.Fatalf("execs = %v, want [SET TRANSACTION READ ONLY]", rec.execs)
		}
		if !slices.Equal(rec.queries, []string{"SELECT 1 FROM DUAL"}) {
			t.Fatalf("queries = %v, want [SELECT 1 FROM DUAL]", rec.queries)
		}
		if rec.committed || !rec.rolledBack {
			t.Fatalf("committed=%v rolledBack=%v, want false/true", rec.committed, rec.rolledBack)
		}
	})

	t.Run("read_only_fails_closed_when_set_transaction_errors", func(t *testing.T) {
		rec := &fakeOracleRecorder{failSetRO: true}
		openSQL = func(string, string) (*sql.DB, error) {
			return sql.OpenDB(fakeOracleConnector{rec: rec}), nil
		}
		if _, err := oracle.Run(t.Context(), Query{SQL: "SELECT 1 FROM DUAL"}); err != ErrConnect {
			t.Fatalf("Run err = %v, want %v", err, ErrConnect)
		}
		if len(rec.queries) != 0 {
			t.Fatalf("query executed after SET TRANSACTION READ ONLY failed: %v", rec.queries)
		}
		if !rec.rolledBack {
			t.Fatal("transaction not rolled back on failure")
		}
	})

	t.Run("write_mode_skips_set_transaction_read_only", func(t *testing.T) {
		rec := &fakeOracleRecorder{}
		openSQL = func(string, string) (*sql.DB, error) {
			return sql.OpenDB(fakeOracleConnector{rec: rec}), nil
		}
		res, err := oracle.Run(t.Context(), Query{SQL: "UPDATE example SET label = 'ok'", Write: true})
		if err != nil {
			t.Fatalf("Run write failed: %v", err)
		}
		if res.Affected == nil || *res.Affected != 1 {
			t.Fatalf("unexpected affected: %v", res.Affected)
		}
		if !slices.Equal(rec.execs, []string{"UPDATE example SET label = 'ok'"}) {
			t.Fatalf("execs = %v, want only UPDATE", rec.execs)
		}
		if !rec.committed {
			t.Fatal("write transaction not committed")
		}
	})
}
