// Package database operates on application databases, separate from launcher state.
package database

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
	go_ora "github.com/sijms/go-ora/v2"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var ErrConnect = errors.New("check the database address, TLS certificate, user and password")
var ErrTLS = errors.New("database TLS negotiation failed. Check TLS support and the server certificate. For a verified local-only server, review the loopback option")
var ErrAuth = errors.New("the database rejected the account. Check the username and password")
var ErrNetwork = errors.New("could not reach the database. Check the host, port and listener")
var ErrReadOnly = errors.New("write blocked in read-only mode. Review the statement before enabling writes for one statement")
var ErrQuery = errors.New("query failed, check the statement and database permissions")
var ErrLimit = errors.New("result size limit reached, select fewer columns or shorter values")
var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
var oracleService = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.$-]{0,127}$`)
var oracleUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.$#-]{0,127}$`)
var openSQL = sql.Open

type Target struct {
	Profile  state.Database
	Password string `json:"-"`
	Path     string `json:"-"`
}

func (t Target) valid() bool {
	d := t.Profile
	if !keyPattern.MatchString(d.Key) {
		return false
	}
	if d.Engine == "sqlite" {
		return t.Path != "" && d.Host == "" && d.Database == "" && d.Port == 0 && d.User == "" && t.Password == "" && !d.LocalPlaintext
	}
	switch d.Engine {
	case "postgres", "mysql", "mariadb", "sqlserver", "oracle":
	default:
		return false
	}
	ip := net.ParseIP(d.Host)
	if !((ip != nil || hostname.MatchString(d.Host)) && (!d.LocalPlaintext || ip.IsLoopback()) && d.Port > 0 && d.Port <= 65535 && d.User != "" && d.Database != "" && len(d.User) <= 128 && len(d.Database) <= 128 && t.Password != "" && !strings.ContainsAny(d.User+d.Database+t.Password, "\x00\n\r")) {
		return false
	}
	if d.Engine == "oracle" && (!oracleService.MatchString(d.Database) || !oracleUser.MatchString(d.User)) {
		return false
	}
	return true
}

func (t Target) networkDSN() (string, string, error) {
	if !t.valid() {
		return "", "", state.ErrInvalid
	}
	d := t.Profile
	switch d.Engine {
	case "sqlserver":
		u := url.URL{Scheme: "sqlserver", User: url.UserPassword(d.User, t.Password), Host: net.JoinHostPort(d.Host, strconv.Itoa(d.Port))}
		q := u.Query()
		q.Set("database", d.Database)
		q.Set("app name", "neosco-launcher")
		q.Set("connection timeout", "5")
		q.Set("dial timeout", "5")
		q.Set("disableretry", "true")
		if d.LocalPlaintext {
			q.Set("encrypt", "disable")
		} else {
			q.Set("encrypt", "true")
			q.Set("TrustServerCertificate", "false")
			q.Set("tlsmin", "1.2")
		}
		u.RawQuery = q.Encode()
		return "sqlserver", u.String(), nil
	case "oracle":
		options := map[string]string{"CONNECT TIMEOUT": "5"}
		if !d.LocalPlaintext {
			options["SSL"] = "true"
			options["SSL VERIFY"] = "true"
		}
		return "oracle", go_ora.BuildUrl(d.Host, d.Port, d.Database, d.User, t.Password, options), nil
	default:
		return "", "", state.ErrInvalid
	}
}

func (t Target) open(readOnly bool) (*sql.DB, error) {
	if !t.valid() {
		return nil, state.ErrInvalid
	}
	d := t.Profile
	switch d.Engine {
	case "sqlite":
		st, err := os.Lstat(t.Path)
		if err != nil || !st.Mode().IsRegular() {
			return nil, ErrConnect
		}
		path, err := filepath.Abs(t.Path)
		if err != nil {
			return nil, err
		}
		path = filepath.ToSlash(path)
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		mode := "rw"
		if readOnly {
			mode = "ro"
		}
		uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=" + mode + "&_pragma=trusted_schema(0)&_pragma=busy_timeout(2000)&_pragma=foreign_keys(1)"}
		return sql.Open("sqlite", uri.String())
	case "sqlserver", "oracle":
		driver, dsn, err := t.networkDSN()
		if err != nil {
			return nil, err
		}
		return openSQL(driver, dsn)
	case "postgres":
		cfg, err := pgx.ParseConfig("host=127.0.0.1 sslmode=disable")
		if err != nil {
			return nil, ErrConnect
		}
		cfg.Host, cfg.Port, cfg.User, cfg.Database, cfg.Password = d.Host, uint16(d.Port), d.User, d.Database, t.Password
		cfg.ConnectTimeout = 5 * time.Second
		cfg.Fallbacks = nil
		cfg.RuntimeParams = map[string]string{"application_name": "neosco-launcher"}
		if !d.LocalPlaintext {
			cfg.TLSConfig = &tls.Config{ServerName: d.Host, MinVersion: tls.VersionTLS12}
		}
		return stdlib.OpenDB(*cfg), nil
	default:
		cfg := mysql.NewConfig()
		cfg.Net = "tcp"
		cfg.Addr = net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
		cfg.User, cfg.Passwd, cfg.DBName = d.User, t.Password, d.Database
		cfg.Timeout = 5 * time.Second
		if !d.LocalPlaintext {
			cfg.TLS = &tls.Config{ServerName: d.Host, MinVersion: tls.VersionTLS12}
		}
		conn, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, ErrConnect
		}
		return sql.OpenDB(conn), nil
	}
}

// Map only recognized failures. Raw driver messages can include connection details.
func connectionFailure(err error) error {
	var pg *pgconn.PgError
	var my *mysql.MySQLError
	var cert *tls.CertificateVerificationError
	var network *net.OpError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.As(err, &pg) && (pg.Code == "28P01" || pg.Code == "28000"), errors.As(err, &my) && my.Number == 1045:
		return ErrAuth
	case errors.As(err, &cert), errors.Is(err, mysql.ErrNoTLS), strings.Contains(err.Error(), "server refused TLS connection"):
		return ErrTLS
	case errors.As(err, &network):
		return ErrNetwork
	default:
		return ErrConnect
	}
}

func (t Target) Check(ctx context.Context, create bool) (retErr error) {
	if !t.valid() {
		return state.ErrInvalid
	}
	created := false
	defer func() {
		if retErr != nil && created {
			_ = os.Remove(t.Path)
		}
	}()
	if create && t.Profile.Engine == "sqlite" {
		if err := os.MkdirAll(filepath.Dir(t.Path), 0700); err != nil {
			return ErrConnect
		}
		f, err := os.OpenFile(t.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if errors.Is(err, os.ErrExist) {
			return state.ErrDuplicate
		}
		if err != nil {
			return ErrConnect
		}
		created = true
		if err = f.Close(); err != nil {
			return ErrConnect
		}
	}
	db, err := t.open(!create)
	if err != nil {
		return err
	}
	defer db.Close()
	var n int
	query := "SELECT 1"
	switch t.Profile.Engine {
	case "sqlite":
		query = "PRAGMA schema_version"
		if create {
			if _, err = db.ExecContext(ctx, "PRAGMA user_version=0"); err != nil {
				return ErrConnect
			}
		}
	case "oracle":
		query = "SELECT 1 FROM DUAL"
	}
	if err = db.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return connectionFailure(err)
	}
	return nil
}

func restrict(conn *sql.Conn) error {
	for id, limit := range map[int]int{sqlite3.SQLITE_LIMIT_ATTACHED: 0, sqlite3.SQLITE_LIMIT_LENGTH: 1 << 20, sqlite3.SQLITE_LIMIT_COLUMN: 256} {
		if _, err := sqlite.Limit(conn, id, limit); err != nil {
			return err
		}
	}
	return nil
}
