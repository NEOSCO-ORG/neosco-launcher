package state

import (
	"errors"
	"os"
	"path/filepath"
)

// DeleteEnvironment removes an environment and all remaining launcher-owned
// records scoped to it in one transaction. Callers are responsible for
// stopping managed processes and removing managed files.
func (s *Store) DeleteEnvironment(actor, env string) error {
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
