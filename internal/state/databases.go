package state

import (
	"database/sql"
	"encoding/json"
	"errors"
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
	rows, err := s.db.Query("SELECT profile FROM databases WHERE environment=? ORDER BY key", env)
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
	tx, err := s.db.Begin()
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
