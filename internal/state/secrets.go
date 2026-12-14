package state

import (
	"database/sql"
	"regexp"
	"strings"
)

var variable = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var reserved = regexp.MustCompile(`^(NEOSCO_|LD_|DYLD_|PYTHON|NODE_|RUBY|PERL|BASH|GIT_|JAVA_|JDK_|GODEBUG|COMSPEC|SYSTEMROOT|WINDIR|TEMP$|TMP|PORT$|HOST$|PATH$|HOME$|LANG$|ENV$|SHELL$)`)

func validVariable(name string) bool {
	return variable.MatchString(name) && !reserved.MatchString(name)
}

func (s *Store) SetSecret(actor, env, key, name, value string, clear bool) error {
	if !validVariable(name) || strings.ContainsAny(value, "\r\n\x00") || clear && value != "" {
		return ErrInvalid
	}
	owner := env + "/" + key
	action := "secret.assign"
	if clear {
		action = "secret.revoke"
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, action, owner+"/"+name, func(tx *sql.Tx) error {
		var count int
		var collision bool
		if err := tx.QueryRow("SELECT count(*)+(SELECT count(*) FROM secrets WHERE scope='process' AND owner=?),coalesce(max(name=?),0) FROM secret_grants WHERE environment=? AND app=?", owner, name, env, key).Scan(&count, &collision); err != nil {
			return err
		}
		if collision {
			return ErrInvalid
		}
		if clear {
			result, err := tx.Exec("DELETE FROM secrets WHERE scope='process' AND owner=? AND field=?", owner, name)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n == 0 {
				return ErrMissing
			}
		} else {
			var exists bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE scope='process' AND owner=? AND field=?)", owner, name).Scan(&exists); err != nil {
				return err
			}
			if value == "" {
				if exists {
					return nil
				}
				return ErrInvalid
			}
			if !exists && count >= 64 {
				return ErrInvalid
			}
			if err := s.vault.put(tx, ref{"process", owner, name}, []byte(value)); err != nil {
				return err
			}
		}
		result, err := tx.Exec("UPDATE applications SET secret_revision=secret_revision+1 WHERE environment=? AND key=? AND json_extract(desired,'$.kind')='process'", env, key)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return ErrMissing
		}
		return nil
	})
}

func (s *Store) SecretNames(env, key string) ([]string, error) {
	rows, err := s.db.Query("SELECT field FROM secrets WHERE scope='process' AND owner=? ORDER BY field", env+"/"+key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func (s *Store) ProcessSecrets(a Application) (map[string]string, error) {
	if a.Desired.Kind != "process" {
		return nil, ErrInvalid
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	names, err := s.SecretNames(a.Environment, a.Key)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var revision int
	if err = tx.QueryRow("SELECT secret_revision FROM applications WHERE environment=? AND key=?", a.Environment, a.Key).Scan(&revision); err != nil {
		return nil, err
	}
	if revision != a.SecretRevision {
		return nil, ErrStale
	}
	values := map[string]string{}
	for _, name := range names {
		value, err := s.vault.get(tx, ref{"process", a.Environment + "/" + a.Key, name})
		if err != nil {
			return nil, err
		}
		values[name] = string(value)
	}
	rows, err := tx.Query("SELECT name FROM secret_grants WHERE environment=? AND app=?", a.Environment, a.Key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var shared []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		shared = append(shared, name)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, name := range shared {
		value, err := s.vault.get(tx, ref{"shared", "global", name})
		if err != nil {
			return nil, err
		}
		values[name] = string(value)
	}
	return values, nil
}
