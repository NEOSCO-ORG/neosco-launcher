package state

import (
	"database/sql"
	"errors"
)

type Route struct {
	Port        int    `json:"port"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Alias       string `json:"alias"`
	Domain      string `json:"domain"`
	Canonical   string `json:"canonical"`
	Default     bool   `json:"default"`
}

func (s *Store) Routes() ([]Route, error) {
	rows, err := s.readDB.Query("SELECT environment,app,alias,domain,canonical_mode,fallback,dedicated_port FROM routing ORDER BY environment,app")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	routes := []Route{}
	for rows.Next() {
		var r Route
		if err = rows.Scan(&r.Environment, &r.App, &r.Alias, &r.Domain, &r.Canonical, &r.Default, &r.Port); err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	return routes, rows.Err()
}

var ErrRoute = errors.New("public alias, domain or default is in use")

func (s *Store) SetRoute(actor string, r Route) error {
	if s.ports.Reserved(r.Port) {
		return ErrInvalid
	}
	if r.Canonical == "" {
		r.Canonical = "off"
	}
	if r.Canonical != "off" && r.Canonical != "redirect" && r.Canonical != "not-found" {
		return ErrInvalid
	}
	return s.change(actor, "route.configure", r.Environment+"/"+r.App, func(tx *sql.Tx) error {
		// Stable keys remain reserved even when their public alias differs.
		if r.App == "" && r.Alias != r.Environment || r.App != "" && r.Alias != r.App {
			var exists bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM routing WHERE (app='' AND ?='' AND environment=?) OR (app!='' AND ?!='' AND environment=? AND app=?))", r.App, r.Alias, r.App, r.Environment, r.Alias).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrRoute
			}
		}
		if r.App != "" {
			var used bool
			if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM databases WHERE environment=? AND key=?)", r.Environment, r.Alias).Scan(&used); err != nil {
				return err
			}
			if used {
				return ErrRoute
			}
		}
		// Base-path arguments are materialized at launch. Mark only affected
		// running applications pending when an alias changes.
		if _, err := tx.Exec(`UPDATE applications SET secret_revision=secret_revision+1
        WHERE environment=? AND (?='' OR key=?) AND active IS NOT NULL
        AND EXISTS(SELECT 1 FROM json_each(active,'$.args') WHERE instr(value,'{basePath}')>0)
        AND EXISTS(SELECT 1 FROM routing WHERE environment=? AND app=? AND alias<>?)`,
			r.Environment, r.App, r.App, r.Environment, r.App, r.Alias); err != nil {
			return err
		}
		result, err := tx.Exec("UPDATE OR IGNORE routing SET alias=?,domain=?,canonical_mode=?,fallback=?,dedicated_port=? WHERE environment=? AND app=?", r.Alias, r.Domain, r.Canonical, r.Default, r.Port, r.Environment, r.App)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrRoute
		}
		return nil
	})
}
