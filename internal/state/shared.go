package state

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"strings"
)

type Shared struct {
	File         bool     `json:"file"`
	Name         string   `json:"name"`
	Revision     string   `json:"revision,omitempty"`
	Environments []string `json:"environments,omitempty"`
	Consumers    []string `json:"consumers"`
}

// A scoped read returns only delegated names and the local application keys.
func (s *Store) SharedSecrets(env string) ([]Shared, error) {
	rows, err := s.readDB.Query(`SELECT s.name,s.revision,v.file_delivery,coalesce(d.environment,''),coalesce(g.app,'')
 FROM shared_secrets s JOIN secrets v ON v.scope='shared' AND v.owner='global' AND v.field=s.name LEFT JOIN delegations d USING(name)
 LEFT JOIN secret_grants g USING(name,environment)
 WHERE ?='' OR d.environment=? ORDER BY s.name,d.environment,g.app`, env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Shared{}
	for rows.Next() {
		var name, rev, e, app string
		var file bool
		if err = rows.Scan(&name, &rev, &file, &e, &app); err != nil {
			return nil, err
		}
		if len(items) == 0 || items[len(items)-1].Name != name {
			items = append(items, Shared{Name: name, File: file, Consumers: []string{}})
		}
		x := &items[len(items)-1]
		if env == "" {
			x.Revision = rev
			if e != "" && (len(x.Environments) == 0 || x.Environments[len(x.Environments)-1] != e) {
				x.Environments = append(x.Environments, e)
			}
			if app != "" {
				app = e + "/" + app
			}
		}
		if app != "" {
			x.Consumers = append(x.Consumers, app)
		}
	}
	return items, rows.Err()
}

type SharedChange struct {
	File         *bool    `json:"file"`
	Name         string   `json:"name"`
	Revision     string   `json:"revision"`
	Environments []string `json:"environments"`
	Value        string   `json:"value"`
	Clear        bool     `json:"clear"`
}

func (s *Store) SaveShared(actor string, c SharedChange) error {
	if !ValidVariable(c.Name) || strings.ContainsAny(c.Value, "\r\n\x00") || c.Clear && (c.Value != "" || len(c.Environments) > 0) {
		return ErrInvalid
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	action := "shared.save"
	if c.Clear {
		action = "shared.delete"
	}
	return s.change(actor, action, c.Name, func(tx *sql.Tx) error {
		var rev string
		err := tx.QueryRow("SELECT revision FROM shared_secrets WHERE name=?", c.Name).Scan(&rev)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if rev != c.Revision {
			return ErrStale
		}
		if rev == "" && c.Value == "" {
			return ErrInvalid
		}
		if _, err = tx.Exec("INSERT INTO shared_secrets(name,revision) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET revision=excluded.revision", c.Name, rand.Text()); err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, env := range c.Environments {
			if keep[env] || env == "" {
				return ErrInvalid
			}
			keep[env] = true
			if _, err = tx.Exec("INSERT INTO delegations(name,environment) VALUES(?,?) ON CONFLICT DO NOTHING", c.Name, env); err != nil {
				return ErrInvalid
			}
		}
		rows, err := tx.Query("SELECT environment FROM delegations WHERE name=?", c.Name)
		if err != nil {
			return err
		}
		defer rows.Close()
		var scopes []string
		for rows.Next() {
			var e string
			if err = rows.Scan(&e); err != nil {
				return err
			}
			scopes = append(scopes, e)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		r := ref{"shared", "global", c.Name}
		changed, err := deliveryChanged(tx, r, c.File)
		if err != nil {
			return err
		}
		for _, env := range scopes {
			if !keep[env] || c.Value != "" || changed {
				if _, err = tx.Exec(`UPDATE applications SET secret_revision=secret_revision+1 WHERE environment=? AND key IN (SELECT app FROM secret_grants WHERE name=? AND environment=?)`, env, c.Name, env); err != nil {
					return err
				}
			}
			if !keep[env] {
				if _, err = tx.Exec("DELETE FROM delegations WHERE name=? AND environment=?", c.Name, env); err != nil {
					return err
				}
			}
		}
		if c.Clear {
			if _, err = tx.Exec("DELETE FROM shared_secrets WHERE name=?", c.Name); err != nil {
				return err
			}
			_, err = tx.Exec("DELETE FROM secrets WHERE scope='shared' AND owner='global' AND field=?", c.Name)
			return err
		}
		if c.Value != "" {
			if err = s.vault.put(tx, r, []byte(c.Value)); err != nil {
				return err
			}
		}
		return setDelivery(tx, r, c.File)
	})
}

func (s *Store) GrantShared(actor, env, app, name string, clear bool) error {
	if !ValidVariable(name) {
		return ErrInvalid
	}
	action := "shared.grant"
	if clear {
		action = "shared.revoke"
	}
	return s.change(actor, action, env+"/"+app+"/"+name, func(tx *sql.Tx) error {
		var delegated bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM delegations WHERE name=? AND environment=?)", name, env).Scan(&delegated); err != nil {
			return err
		}
		if !delegated {
			return ErrMissing
		}
		result, err := tx.Exec("UPDATE applications SET secret_revision=secret_revision+1 WHERE environment=? AND key=? AND json_extract(desired,'$.kind')='process'", env, app)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrMissing
		}
		if clear {
			result, err = tx.Exec("DELETE FROM secret_grants WHERE name=? AND environment=? AND app=?", name, env, app)
		} else {
			var count int
			var collision bool
			if err = tx.QueryRow(`SELECT count(*)+(SELECT count(*) FROM secret_grants WHERE environment=? AND app=?),coalesce(max(field=?),0) FROM secrets WHERE scope='process' AND owner=?`, env, app, name, env+"/"+app).Scan(&count, &collision); err != nil {
				return err
			}
			if collision || count >= 64 {
				return ErrInvalid
			}
			result, err = tx.Exec("INSERT INTO secret_grants(name,environment,app) VALUES(?,?,?) ON CONFLICT DO NOTHING", name, env, app)
		}
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrStale
		}
		_, err = tx.Exec("UPDATE shared_secrets SET revision=? WHERE name=?", rand.Text(), name)
		return err
	})
}
