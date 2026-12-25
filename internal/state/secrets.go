package state

import (
	"database/sql"
	"regexp"
	"strings"
)

var variable = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var reserved = regexp.MustCompile(`^(NEOSCO_|LD_|DYLD_|PYTHON|NODE_|RUBY|PERL|BASH|GIT_|JAVA_|JDK_|GODEBUG|COMSPEC|SYSTEMROOT|WINDIR|TEMP$|TMP|PORT$|HOST$|PATH$|HOME$|LANG$|ENV$|SHELL$)`)

func ValidVariable(name string) bool {
	return variable.MatchString(name) && !reserved.MatchString(name)
}

func (s *Store) SetSecret(actor, env, key, name, value string, clear bool) error {
	return s.SaveSecret(actor, env, key, name, value, clear, nil)
}
func (s *Store) SaveSecret(actor, env, key, name, value string, clear bool, file *bool) error {
	if !ValidVariable(name) || strings.ContainsAny(value, "\r\n\x00") || clear && value != "" {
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
			changed, err := deliveryChanged(tx, ref{"process", owner, name}, file)
			if err != nil {
				return err
			}
			if value == "" {
				if !exists {
					return ErrInvalid
				}
				if !changed {
					return nil
				}
			}
			if !exists && count >= 64 {
				return ErrInvalid
			}
			r := ref{"process", owner, name}
			if value != "" {
				if err := s.vault.put(tx, r, []byte(value)); err != nil {
					return err
				}
			}
			if err = setDelivery(tx, r, file); err != nil {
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
	rows, err := s.readDB.Query("SELECT field FROM secrets WHERE scope='process' AND owner=? ORDER BY field", env+"/"+key)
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

func (s *Store) EnvironmentSecretNames(env string) (map[string][]string, error) {
	rows, err := s.readDB.Query(`SELECT a.key,s.field FROM applications a
 JOIN secrets s ON s.scope='process' AND s.owner=a.environment||'/'||a.key
 WHERE a.environment=? ORDER BY a.key,s.field`, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string][]string{}
	for rows.Next() {
		var app, field string
		if err = rows.Scan(&app, &field); err != nil {
			return nil, err
		}
		names[app] = append(names[app], field)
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
	tx, err := s.readDB.Begin()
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

func deliveryChanged(tx *sql.Tx, r ref, file *bool) (bool, error) {
	if file == nil {
		return false, nil
	}
	var current bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE scope=? AND owner=? AND field=? AND file_delivery=1)", r.Scope, r.Owner, r.Field).Scan(&current)
	return current != *file, err
}
func setDelivery(tx *sql.Tx, r ref, file *bool) error {
	if file == nil {
		return nil
	}
	_, err := tx.Exec("UPDATE secrets SET file_delivery=? WHERE scope=? AND owner=? AND field=?", *file, r.Scope, r.Owner, r.Field)
	return err
}

func (s *Store) FileVariables(env, key string) ([]string, error) {
	rows, err := s.readDB.Query(`SELECT field FROM secrets WHERE file_delivery=1 AND
 ((scope='process' AND owner=?) OR (scope='shared' AND owner='global' AND field IN (SELECT name FROM secret_grants WHERE environment=? AND app=?))) ORDER BY field`, env+"/"+key, env, key)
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

func (s *Store) EnvironmentFileVariables(env string) (map[string][]string, error) {
	rows, err := s.readDB.Query(`SELECT a.key AS app,s.field FROM applications a
 JOIN secrets s ON s.scope='process' AND s.owner=a.environment||'/'||a.key
 WHERE a.environment=? AND s.file_delivery=1
 UNION
 SELECT g.app AS app,s.field FROM secret_grants g
 JOIN secrets s ON s.scope='shared' AND s.owner='global' AND s.field=g.name
 WHERE g.environment=? AND s.file_delivery=1
 ORDER BY app,field`, env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string][]string{}
	for rows.Next() {
		var app, field string
		if err = rows.Scan(&app, &field); err != nil {
			return nil, err
		}
		names[app] = append(names[app], field)
	}
	return names, rows.Err()
}
