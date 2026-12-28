package state

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
)

var ErrPortBlock = errors.New("port block is already assigned or invalid")

// DeleteEnvironment removes an environment and all remaining launcher-owned
// records scoped to it in one transaction. Callers are responsible for
// stopping managed processes and removing managed files.
func (s *Store) DeleteEnvironment(actor, env string) error {
	s.identitiesMu.Lock()
	defer s.identitiesMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM environments WHERE key=?)", env).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrMissing
	}
	like := env + "/%"
	statements := []struct {
		query string
		args  []any
	}{
		{query: "DELETE FROM deliveries WHERE incident IN (SELECT id FROM incidents WHERE environment=?) OR target IN (SELECT name FROM alert_targets WHERE environment=?)", args: []any{env, env}},
		{query: "DELETE FROM incidents WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM temporary_bans WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM secret_grants WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM process_cleanup WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM deployments WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM maintenance_windows WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM snapshots WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM backup_schedules WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM databases WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM routing WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM freshness WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM sources WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM delegations WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM secrets WHERE scope='alert' AND owner='launcher' AND field IN (SELECT name FROM alert_targets WHERE environment=?)", args: []any{env}},
		{query: "DELETE FROM alert_targets WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM traffic_policy WHERE scope=? OR scope LIKE ?", args: []any{env, like}},
		{query: "DELETE FROM traffic_policy_revisions WHERE scope=? OR scope LIKE ?", args: []any{env, like}},
		{query: "DELETE FROM error_pages WHERE scope=? OR scope LIKE ?", args: []any{env, like}},
		{query: "DELETE FROM placeholders WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM secrets WHERE (scope='process' AND owner LIKE ?) OR (scope IN ('database','source') AND owner=?)", args: []any{like, env}},
		{query: "DELETE FROM applications WHERE environment=?", args: []any{env}},
		{query: "DELETE FROM environments WHERE key=?", args: []any{env}},
	}
	for _, stmt := range statements {
		if _, err = tx.Exec(stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'environment.delete',?)", actor, env); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.refreshIdentitiesLocked()
}

// MoveEnvironment changes the reserved port block only while no application
// or pending process in the environment is active.
func (s *Store) MoveEnvironment(actor, key string, port int) error {
	if !s.ports.blockStart(port) {
		return ErrPortBlock
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int
	err = tx.QueryRow("SELECT port FROM environments WHERE key=?", key).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	if current == port {
		return nil
	}
	var busy bool
	if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM applications WHERE environment=? AND (active IS NOT NULL OR stopping=1 OR pid!=0 OR active_port!=0)) OR EXISTS(SELECT 1 FROM process_cleanup WHERE environment=?)`, key, key).Scan(&busy); err != nil {
		return err
	}
	if busy {
		return ErrActive
	}
	var used bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM environments WHERE port=? AND key!=?)", port, key).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrPortBlock
	}
	rows, err := tx.Query("SELECT key FROM applications WHERE environment=? AND port IS NOT NULL ORDER BY port,key", key)
	if err != nil {
		return err
	}
	var apps []string
	for rows.Next() {
		var app string
		if err = rows.Scan(&app); err != nil {
			rows.Close()
			return err
		}
		apps = append(apps, app)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(apps) > s.ports.Size {
		return ErrNoPorts
	}
	if _, err = tx.Exec("UPDATE environments SET port=? WHERE key=?", port, key); err != nil {
		return err
	}
	for i, app := range apps {
		if _, err = tx.Exec("UPDATE applications SET port=? WHERE environment=? AND key=?", port+i, key, app); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'environment.move',?)", actor, key+"/"+strconv.Itoa(port)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveEnvironmentFiles(env string) error {
	if !filepath.IsLocal(env) || filepath.Base(env) != env {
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
	return root.RemoveAll(env)
}

// RemoveLogDirectory removes launcher-managed logs for a deleted environment.
func (s *Store) RemoveLogDirectory(env string) error {
	if !filepath.IsLocal(env) || filepath.Base(env) != env {
		return ErrInvalid
	}
	if err := os.RemoveAll(filepath.Join(s.DataDir(), "logs", env)); err != nil {
		return err
	}
	return nil
}
