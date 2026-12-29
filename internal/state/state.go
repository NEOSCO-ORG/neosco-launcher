// Package state owns one launcher's private data directory and SQLite schema.
package state

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gofrs/flock"
	_ "modernc.org/sqlite"
)

const (
	FirstPort     = 20000
	BlockSize     = 16
	applicationID = 0x4e454f31
	SchemaVersion = 50
)

type Store struct {
	ports        PortPlan
	vault        vault
	db           *sql.DB
	readDB       *sql.DB
	allowlist    atomic.Pointer[allowlistSnapshot]
	allowlistMu  sync.Mutex
	identities   atomic.Pointer[identitySnapshot]
	identitiesMu sync.Mutex
	pruneMu      sync.Mutex
	onArchive    func()
	onExportRead func()
	lock         *flock.Flock
	closeMu      sync.Mutex
	closed       bool
	onClose      []func()
}

func Open(dir, seedPort string) (*Store, error) {
	return OpenDriver(dir, seedPort, "sqlite")
}

func OpenDriver(dir, seedPort, driver string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("use a private data directory (mode 0700)")
	}
	lock := flock.New(filepath.Join(dir, "engine.lock"))
	held, err := lock.TryLock()
	if err != nil {
		return nil, err
	}
	if !held {
		return nil, errors.New("another launcher owns this data directory")
	}
	store := &Store{lock: lock}
	ok := false
	defer func() {
		if !ok {
			store.Close()
		}
	}()
	path := filepath.Join(dir, "state.db")
	fresh := false
	info, err = os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fresh = true
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return nil, errors.New("state.db must be a regular file")
	default:
		fresh = info.Size() == 0
	}
	db, err := sql.Open(driver, path)
	if err != nil {
		return nil, err
	}
	store.db = db
	db.SetMaxOpenConns(1)
	if err = store.initialize(fresh, seedPort); err != nil {
		return nil, fmt.Errorf("initialize state: %w", err)
	}
	readDSN, err := readOnlyDSN(path)
	if err != nil {
		return nil, fmt.Errorf("build read-only dsn: %w", err)
	}
	readDB, err := sql.Open(driver, readDSN)
	if err != nil {
		return nil, fmt.Errorf("open read-only state: %w", err)
	}
	readConns := min(max(4, runtime.NumCPU()), 8)
	readDB.SetMaxOpenConns(readConns)
	readDB.SetMaxIdleConns(readConns)
	store.readDB = readDB
	if err = readDB.Ping(); err != nil {
		return nil, fmt.Errorf("ping read-only state: %w", err)
	}
	if err = store.refreshIdentities(); err != nil {
		return nil, fmt.Errorf("load identities: %w", err)
	}
	if err = store.loadVault(dir); err != nil {
		return nil, err
	}
	ok = true
	return store, nil
}

func readOnlyDSN(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	slash := filepath.ToSlash(abs)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{
		Scheme:   "file",
		Path:     slash,
		RawQuery: "_busy_timeout=5000&_query_only=on",
	}).String(), nil
}

func (s *Store) OnClose(fn func()) {
	if fn == nil {
		return
	}
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		fn()
		return
	}
	s.onClose = append(s.onClose, fn)
	s.closeMu.Unlock()
}

func (s *Store) Close() error {
	s.closeMu.Lock()
	s.closed = true
	callbacks := s.onClose
	s.onClose = nil
	s.closeMu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
	var readErr, writeErr error
	if s.readDB != nil {
		readErr = s.readDB.Close()
	}
	if s.db != nil {
		writeErr = s.db.Close()
	}
	return errors.Join(readErr, writeErr, s.lock.Unlock())
}

func (s *Store) initialize(fresh bool, seed string) error {
	var id, version int
	if err := s.db.QueryRow("PRAGMA application_id").Scan(&id); err != nil {
		return err
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if !fresh && (id != applicationID || version < 1 || version > SchemaVersion) {
		return errors.New("unrecognized state.db or unsupported schema, choose another data directory")
	}
	if version != SchemaVersion {
		if err := s.upgrade(version, seed); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000"); err != nil {
		return err
	}
	var adminAllow string
	if err := s.db.QueryRow("SELECT first_port,last_port,block_size,admin_allow FROM settings WHERE id=1").Scan(&s.ports.First, &s.ports.Last, &s.ports.Size, &adminAllow); err != nil {
		return err
	}
	s.allowlist.Store(loadAllowlistSnapshot(adminAllow))
	return nil
}

func (s *Store) upgrade(version int, seed string) error {
	// SQLite table replacements require foreign keys disabled before Begin.
	// This connection is private until Open returns. Check all references
	// before committing and restore enforcement even on failure.
	if _, err := s.db.Exec("PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	err := s.migrate(version, seed)
	_, enableErr := s.db.Exec("PRAGMA foreign_keys=ON")
	return errors.Join(err, enableErr)
}
func (s *Store) migrate(version int, seed string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	fresh := version == 0
	var plan PortPlan
	var admin int
	if fresh {
		plan, admin, err = seedPorts(seed)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO settings(id,admin_port) VALUES(1,?)", FirstPort); err != nil {
			return err
		}
		if _, err = tx.Exec(fmt.Sprintf("PRAGMA application_id=%d", applicationID)); err != nil {
			return err
		}
		version = 1
	}
	for i := version + 1; i <= SchemaVersion; i++ {
		ddl, err := migrations.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			return err
		}
		if _, err = tx.Exec(string(ddl)); err != nil {
			return fmt.Errorf("migration %d: %w", i, err)
		}
	}
	if fresh {
		// Seed only new databases. Existing scopes, including installations
		// without overrides, must keep their previous admission behavior.
		if _, err = tx.Exec(`INSERT INTO traffic_policy(scope,settings) VALUES('*','{"wafProfile":"crs"}')`); err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE settings SET first_port=?,last_port=?,block_size=?,admin_port=? WHERE id=1", plan.First, plan.Last, plan.Size, admin); err != nil {
			return err
		}
	}
	var broken bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)").Scan(&broken); err != nil {
		return err
	}
	if broken {
		return errors.New("state migration left broken references")
	}
	if _, err = tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", SchemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

//go:embed migrations/*.sql
var migrations embed.FS

const schema = `
CREATE TABLE settings(
 id INTEGER PRIMARY KEY CHECK (id = 1),
 admin_port INTEGER NOT NULL CHECK (admin_port BETWEEN 20000 AND 20015)
) STRICT;
CREATE TABLE administrator(
 id INTEGER PRIMARY KEY CHECK (id = 1),
 username TEXT NOT NULL,
 salt BLOB NOT NULL,
 hash BLOB NOT NULL
) STRICT;
CREATE TABLE environments(
 key TEXT PRIMARY KEY,
 name TEXT NOT NULL,
 port INTEGER UNIQUE NOT NULL CHECK (port BETWEEN 20016 AND 29984)
) STRICT;
CREATE TABLE audit(
 id INTEGER PRIMARY KEY,
 occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 actor TEXT NOT NULL,
 action TEXT NOT NULL,
 target TEXT NOT NULL
) STRICT;
`

func (s *Store) Port() (int, error) {
	var port int
	err := s.readDB.QueryRow("SELECT admin_port FROM settings WHERE id=1").Scan(&port)
	return port, err
}

type Account struct {
	Username   string
	Salt, Hash []byte
}

func (s *Store) Admin() (*Account, error) {
	a := new(Account)
	err := s.readDB.QueryRow("SELECT username,salt,hash FROM users WHERE global_admin=1 AND disabled=0 LIMIT 1").Scan(&a.Username, &a.Salt, &a.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func (s *Store) Claim(a Account) error {
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("INSERT INTO users(username,salt,hash,global_admin) SELECT ?,?,?,1 WHERE NOT EXISTS (SELECT 1 FROM users)", a.Username, a.Salt, a.Hash)
	if err == nil {
		if n, _ := result.RowsAffected(); n != 1 {
			return errors.New("setup already completed")
		}
	}
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'setup','launcher')", a.Username); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.refreshIdentitiesLocked()
}

type Environment struct {
	Paused        bool   `json:"paused"`
	StableOnly    bool   `json:"stableOnly"`
	StatusVisible bool   `json:"statusVisible"`
	Key           string `json:"key"`
	Name          string `json:"name"`
	Group         string `json:"group"`
	Port          int    `json:"port"`
}

func (s *Store) Environments() ([]Environment, error) {
	rows, err := s.readDB.Query("SELECT key,name,group_label,port,stable_only,paused,status_visible FROM environments ORDER BY name COLLATE NOCASE,key")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Environment{}
	for rows.Next() {
		var e Environment
		if err = rows.Scan(&e.Key, &e.Name, &e.Group, &e.Port, &e.StableOnly, &e.Paused, &e.StatusVisible); err != nil {
			return nil, err
		}
		items = append(items, e)
	}
	return items, rows.Err()
}

var ErrDuplicate = errors.New("environment key already exists")
var ErrNoPorts = errors.New("no free environment port blocks")

func (s *Store) CreateEnvironment(actor, key, name string) (Environment, error) {
	return s.AddEnvironment(actor, Environment{Key: key, Name: name})
}
func (s *Store) AddEnvironment(actor string, e Environment) (Environment, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return e, err
	}
	defer tx.Rollback()
	e, err = s.reserveEnvironment(tx, e)
	if err != nil {
		return e, err
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'environment.create',?)", actor, e.Key); err != nil {
		return e, err
	}
	return e, tx.Commit()
}

func (s *Store) reserveEnvironment(tx *sql.Tx, e Environment) (Environment, error) {
	var err error
	if err = tx.QueryRow(`SELECT min(candidate) FROM
 (SELECT ? + ? AS candidate UNION ALL SELECT port+? FROM environments)
 WHERE NOT EXISTS(SELECT 1 FROM environments WHERE port=candidate)`, s.ports.First, s.ports.Size, s.ports.Size).Scan(&e.Port); err != nil {
		return e, err
	}
	if !s.ports.blockStart(e.Port) {
		return e, ErrNoPorts
	}
	var conflict bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM routing WHERE app='' AND alias=?)", e.Key).Scan(&conflict); err != nil {
		return e, err
	}
	if conflict {
		return e, ErrDuplicate
	}
	result, err := tx.Exec("INSERT INTO environments(key,name,group_label,port,stable_only,status_visible) VALUES(?,?,?,?,?,?) ON CONFLICT(key) DO NOTHING", e.Key, e.Name, e.Group, e.Port, e.StableOnly, e.StatusVisible)
	if err != nil {
		return e, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return e, err
	}
	if n == 0 {
		return e, ErrDuplicate
	}
	return e, nil
}
