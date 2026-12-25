package state

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Portable uses a separate allowlist. Adding a runtime field cannot silently
// add it to exports. File paths and public endpoints require local setup.
type ScopedSettings struct {
	App    string          `json:"app,omitempty"`
	Policy json.RawMessage `json:"policy,omitempty"`
	Pages  map[int]Page    `json:"pages,omitempty"`
}

type Portable struct {
	Overrides  []ScopedSettings `json:"overrides,omitempty"`
	Databases  []string         `json:"databases,omitempty"`
	Version    int              `json:"version"`
	Key        string           `json:"key"`
	Name       string           `json:"name"`
	Group      string           `json:"group,omitempty"`
	StableOnly bool             `json:"stableOnly"`
	Sources    []string         `json:"sources"`
	Apps       []Definition     `json:"apps"`
}
type Definition struct {
	Logging     *LogPolicy `json:"logging,omitempty"`
	Key         string     `json:"key"`
	DisplayName string     `json:"displayName,omitempty"`
	Alias       string     `json:"alias"`
	Default     bool       `json:"default"`
	Kind        string     `json:"kind"`
	SPA         bool       `json:"spa,omitempty"`
	Args        []string   `json:"args,omitempty"`
	Probe       string     `json:"probe,omitempty"`
	Health      string     `json:"health,omitempty"`
	Parallel    bool       `json:"parallel,omitempty"`
	Secrets     []string   `json:"secrets,omitempty"`
}
type Placeholder struct {
	App  string `json:"app"`
	Name string `json:"name"`
}

const configured = `SELECT '' AS app,name FROM sources WHERE environment=?
 UNION SELECT key,field FROM applications JOIN secrets ON scope='process' AND owner=environment||'/'||key WHERE environment=?
 UNION SELECT app,name FROM secret_grants WHERE environment=?
 UNION SELECT '@database',key FROM databases WHERE environment=?`
const requested = `SELECT app,name FROM placeholders WHERE environment=?`

func requirements(tx *sql.Tx, env string, missing bool) ([]Placeholder, error) {
	query := requested + " UNION " + configured
	if missing {
		query = requested + " EXCEPT SELECT app,name FROM (" + configured + ")"
	}
	rows, err := tx.Query(query+" ORDER BY app,name", env, env, env, env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Placeholder{}
	for rows.Next() {
		var item Placeholder
		if err = rows.Scan(&item.App, &item.Name); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}
func (s *Store) Missing(env string) ([]Placeholder, error) {
	tx, err := s.readDB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return requirements(tx, env, true)
}
func (s *Store) Export(actor, key string) (Portable, error) {
	out := Portable{Version: 1, Key: key, Sources: []string{}, Apps: []Definition{}}
	err := s.change(actor, "environment.export", key, func(tx *sql.Tx) error {
		if err := tx.QueryRow("SELECT name,group_label,stable_only FROM environments WHERE key=?", key).Scan(&out.Name, &out.Group, &out.StableOnly); err != nil {
			if err == sql.ErrNoRows {
				return ErrMissing
			}
			return err
		}
		fields, err := requirements(tx, key, false)
		if err != nil {
			return err
		}
		secrets := map[string][]string{}
		for _, f := range fields {
			if f.App == "@database" {
				out.Databases = append(out.Databases, f.Name)
			} else if f.App == "" {
				out.Sources = append(out.Sources, f.Name)
			} else {
				secrets[f.App] = append(secrets[f.App], f.Name)
			}
		}
		rows, err := tx.Query(`SELECT a.key,a.display_name,r.alias,r.fallback,a.desired FROM applications a JOIN routing r ON r.environment=a.environment AND r.app=a.key WHERE a.environment=? ORDER BY a.key`, key)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item Definition
			var raw string
			if err = rows.Scan(&item.Key, &item.DisplayName, &item.Alias, &item.Default, &raw); err != nil {
				return err
			}
			var c Config
			if err = json.Unmarshal([]byte(raw), &c); err != nil {
				return err
			}
			item.Logging = c.Logging
			item.Probe = c.Probe
			item.Kind, item.SPA, item.Args, item.Health, item.Parallel, item.Secrets = c.Kind, c.SPA, c.Args, c.Health, c.Parallel, secrets[item.Key]
			out.Apps = append(out.Apps, item)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		// Store only relative scopes. Import always rebinds them to the new environment.
		scopes := append([]Definition{{}}, out.Apps...)
		for _, item := range scopes {
			scope := key
			if item.Key != "" {
				scope += "/" + item.Key
			}
			entry := ScopedSettings{App: item.Key, Pages: map[int]Page{}}
			var policy string
			err = tx.QueryRow("SELECT settings FROM traffic_policy WHERE scope=?", scope).Scan(&policy)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if policy != "" {
				if !json.Valid([]byte(policy)) {
					return ErrInvalid
				}
				entry.Policy = json.RawMessage(policy)
			}
			pages, err := tx.Query("SELECT status,template,intercept FROM error_pages WHERE scope=?", scope)
			if err != nil {
				return err
			}
			for pages.Next() {
				var status int
				var page Page
				if err = pages.Scan(&status, &page.Template, &page.Intercept); err != nil {
					pages.Close()
					return err
				}
				entry.Pages[status] = page
			}
			if err = pages.Err(); err != nil {
				return err
			}
			if len(entry.Pages) > 0 || len(entry.Policy) > 0 {
				out.Overrides = append(out.Overrides, entry)
			}
		}
		return nil
	})
	return out, err
}

var portableKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func (p Portable) validate() error {
	if p.Version != 1 || !portableKey.MatchString(p.Key) || p.Key == "neosco-launcher" || strings.TrimSpace(p.Name) == "" || utf8.RuneCountInString(p.Name) > 80 || !ValidGroup(p.Group) || len(p.Apps) > 4096 || p.Apps == nil {
		return ErrInvalid
	}
	reserved := map[string]string{}
	for _, name := range p.Databases {
		if !portableKey.MatchString(name) {
			return ErrInvalid
		}
		reserved[name] = name
	}
	fallback := false
	for _, d := range p.Apps {
		if !portableKey.MatchString(d.Key) || !portableKey.MatchString(d.Alias) || d.Alias == "neosco-launcher" || fallback && d.Default || !ValidDisplayName(d.DisplayName) {
			return ErrInvalid
		}
		if reserved[d.Key] != "" || reserved[d.Alias] != "" {
			return ErrDuplicate
		}
		reserved[d.Key], reserved[d.Alias] = d.Key, d.Key
		fallback = fallback || d.Default
		switch d.Kind {
		case "process":
			if (d.Logging != nil && !d.Logging.Valid()) || !ValidProbe(d.Probe, d.Health) || len(d.Args) > 128 || len(d.Secrets) > 64 || d.SPA {
				return ErrInvalid
			}
			for _, arg := range d.Args {
				if strings.ContainsAny(arg, "\x00\r\n") {
					return ErrInvalid
				}
			}
		case "static":
			if d.Logging != nil || d.Probe != "" || d.Health != "" || len(d.Args) > 0 || len(d.Secrets) > 0 || d.Parallel {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}
func (s *Store) Import(actor string, p Portable) (Environment, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Group = strings.TrimSpace(p.Group)
	var e Environment
	if err := p.validate(); err != nil {
		return e, err
	}
	err := s.change(actor, "environment.import", p.Key, func(tx *sql.Tx) error {
		var err error
		e, err = s.reserveEnvironment(tx, Environment{Key: p.Key, Name: p.Name, Group: p.Group, StableOnly: p.StableOnly})
		if err != nil {
			return err
		}
		placeholders := func(app string, fields []string) error {
			seen := map[string]bool{}
			for _, name := range fields {
				isConnection := app == "" || app == "@database"
				if seen[name] || isConnection && !portableKey.MatchString(name) || !isConnection && !ValidVariable(name) {
					return ErrInvalid
				}
				seen[name] = true
				if _, err := tx.Exec("INSERT INTO placeholders VALUES(?,?,?)", p.Key, app, name); err != nil {
					return err
				}
			}
			return nil
		}
		if err = placeholders("@database", p.Databases); err != nil {
			return err
		}
		if err = placeholders("", p.Sources); err != nil {
			return err
		}
		for _, item := range p.Apps {
			cfg := Config{Logging: item.Logging, Kind: item.Kind, SPA: item.SPA, Args: item.Args, Probe: item.Probe, Health: item.Health, Parallel: item.Parallel}
			raw, err := json.Marshal(cfg)
			if err != nil || len(raw) > 8192 {
				return ErrInvalid
			}
			if err = insertApp(tx, p.Key, item.Key, string(raw)); err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE applications SET display_name=? WHERE environment=? AND key=?", item.DisplayName, p.Key, item.Key); err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE routing SET alias=?,fallback=? WHERE environment=? AND app=?", item.Alias, item.Default, p.Key, item.Key); err != nil {
				return err
			}
			if err = placeholders(item.Key, item.Secrets); err != nil {
				return err
			}
		}
		valid := map[string]bool{"": true}
		for _, a := range p.Apps {
			valid[a.Key] = true
		}
		for _, override := range p.Overrides {
			if !valid[override.App] {
				return ErrInvalid
			}
			delete(valid, override.App)
			scope := p.Key
			if override.App != "" {
				scope += "/" + override.App
			}
			if len(override.Policy) > 0 {
				if !json.Valid(override.Policy) {
					return ErrInvalid
				}
				if _, err = tx.Exec("INSERT INTO traffic_policy(scope,settings) VALUES(?,?)", scope, string(override.Policy)); err != nil {
					return err
				}
			}
			for status, page := range override.Pages {
				if _, err = tx.Exec("INSERT INTO error_pages(scope,status,template,intercept) VALUES(?,?,?,?)", scope, status, page.Template, page.Intercept); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return e, err
}
