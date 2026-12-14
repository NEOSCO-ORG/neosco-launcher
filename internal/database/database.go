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
	"github.com/jackc/pgx/v5/stdlib"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var ErrConnect = errors.New("check the database address, TLS certificate, user and password")
var ErrQuery = errors.New("query failed, check the statement and database permissions")
var ErrLimit = errors.New("result size limit reached, select fewer columns or shorter values")
var keyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
var hostname = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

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
	ip := net.ParseIP(d.Host)
	return (d.Engine == "postgres" || d.Engine == "mysql" || d.Engine == "mariadb") && (ip != nil || hostname.MatchString(d.Host)) && (!d.LocalPlaintext || ip.IsLoopback()) && d.Port > 0 && d.Port <= 65535 && d.User != "" && d.Database != "" && len(d.User) <= 128 && len(d.Database) <= 128 && t.Password != "" && !strings.ContainsAny(d.User+d.Database+t.Password, "\x00\n\r")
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

func (t Target) Check(ctx context.Context, create bool) error {
	if !t.valid() {
		return state.ErrInvalid
	}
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
	if t.Profile.Engine == "sqlite" {
		query = "PRAGMA schema_version"
		if create {
			if _, err = db.ExecContext(ctx, "PRAGMA user_version=0"); err != nil {
				return ErrConnect
			}
		}
	}
	if err = db.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return ErrConnect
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
