package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Database profiles are independent of public routes and process slots.
type Database struct {
	Key            string `json:"key"`
	Engine         string `json:"engine"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Database       string `json:"database,omitempty"`
	User           string `json:"user,omitempty"`
	LocalPlaintext bool   `json:"localPlaintext,omitempty"`
}

func (s *Store) DatabasePath(env, key string) string {
	return filepath.Join(s.DataDir(), "databases", env, key, "data.db")
}
func (s *Store) Databases(env string) ([]Database, error) {
	rows, err := s.readDB.Query("SELECT profile FROM databases WHERE environment=? ORDER BY key", env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Database{}
	for rows.Next() {
		var data string
		var d Database
		if err = rows.Scan(&data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(data), &d); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}
func (s *Store) DatabaseCredential(env, key string) (Database, string, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()
	var d Database
	tx, err := s.readDB.Begin()
	if err != nil {
		return d, "", err
	}
	defer tx.Rollback()
	var data string
	if err = tx.QueryRow("SELECT profile FROM databases WHERE environment=? AND key=?", env, key).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return d, "", ErrMissing
		}
		return d, "", err
	}
	if err = json.Unmarshal([]byte(data), &d); err != nil || d.Engine == "sqlite" {
		return d, "", err
	}
	secret, err := s.vault.get(tx, ref{"database", env, key})
	return d, string(secret), err
}
func (s *Store) DeleteDatabase(actor, env, key string) error {
	owner := env + "/" + key
	return s.change(actor, "database.delete", owner, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM databases WHERE environment=? AND key=?)", env, key).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrMissing
		}
		statements := []struct {
			query string
			args  []any
		}{
			{query: "DELETE FROM deliveries WHERE incident IN (SELECT id FROM incidents WHERE environment=? AND app=?)", args: []any{env, key}},
			{query: "DELETE FROM incidents WHERE environment=? AND app=?", args: []any{env, key}},
			{query: "DELETE FROM snapshots WHERE environment=? AND app=?", args: []any{env, key}},
			{query: "DELETE FROM backup_schedules WHERE environment=? AND app=?", args: []any{env, key}},
			{query: "DELETE FROM secrets WHERE scope='database' AND owner=? AND field=?", args: []any{env, key}},
			{query: "DELETE FROM placeholders WHERE environment=? AND app='@database' AND name=?", args: []any{env, key}},
			{query: "DELETE FROM databases WHERE environment=? AND key=?", args: []any{env, key}},
		}
		for _, stmt := range statements {
			if _, err := tx.Exec(stmt.query, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemoveDatabaseFiles deletes the launcher-managed directory for one database
// profile after the state transaction succeeds. The path is confined to the
// databases directory.
func (s *Store) RemoveDatabaseFiles(env, key string) error {
	if !filepath.IsLocal(env) || !filepath.IsLocal(key) || filepath.Base(env) != env || filepath.Base(key) != key {
		return ErrInvalid
	}
	root, err := os.OpenRoot(filepath.Join(s.DataDir(), "databases"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err = root.RemoveAll(filepath.Join(env, key)); err != nil {
		return err
	}
	_ = root.Remove(env)
	return nil
}

func (s *Store) SaveDatabase(actor, env string, d Database, password string, create bool) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return s.change(actor, "database.configure", env+"/"+d.Key, func(tx *sql.Tx) error {
		if create {
			var conflict bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM routing WHERE environment=? AND (app=? OR (app!='' AND alias=?)))", env, d.Key, d.Key).Scan(&conflict); err != nil {
				return err
			}
			if conflict {
				return ErrDuplicate
			}
			if d.Engine != "sqlite" && password == "" {
				return ErrInvalid
			}
			result, err := tx.Exec("INSERT INTO databases(environment,key,profile) SELECT key,?,? FROM environments WHERE key=? ON CONFLICT DO NOTHING", d.Key, string(data), env)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return ErrDuplicate
			}
		} else {
			result, err := tx.Exec("UPDATE databases SET profile=? WHERE environment=? AND key=? AND json_extract(profile,'$.engine')=?", string(data), env, d.Key, d.Engine)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return ErrMissing
			}
		}
		if d.Engine != "sqlite" && password != "" {
			return s.vault.put(tx, ref{"database", env, d.Key}, []byte(password))
		}
		return nil
	})
}
