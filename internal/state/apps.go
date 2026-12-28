package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

type Config struct {
	APIVersion      string            `json:"apiVersion,omitempty"`
	APIApp          string            `json:"apiApp,omitempty"`
	Variables       map[string]string `json:"variables,omitempty"`
	WorkingDir      string            `json:"workingDir,omitempty"`
	DataDir         string            `json:"dataDir,omitempty"`
	Logging         *LogPolicy        `json:"logging,omitempty"`
	Package         string            `json:"package,omitempty"`
	ReleaseParallel bool              `json:"releaseParallel,omitempty"`
	Parallel        bool              `json:"parallel,omitempty"`
	Release         *Release          `json:"release,omitempty"`
	Args            []string          `json:"args,omitempty"`
	Probe           string            `json:"probe,omitempty"`
	Health          string            `json:"health,omitempty"`
	Kind            string            `json:"kind"`
	Path            string            `json:"path"`
	API             string            `json:"api,omitempty"`
	SPA             bool              `json:"spa,omitempty"`
}
type Process struct {
	Job        string
	Port       int
	PID        int
	Started    int64
	Executable string
}
type Application struct {
	LastLogSlot                     int         `json:"-"`
	Resume                          *Config     `json:"-"`
	Stopping                        bool        `json:"-"`
	Supervision                     Supervision `json:"-"`
	Recovery                        Recovery    `json:"-"`
	SecretRevision, AppliedRevision int         `json:"-"`
	Process                         Process     `json:"-"`
	Environment                     string      `json:"environment"`
	Key                             string      `json:"key"`
	DisplayName                     string      `json:"displayName"`
	Port                            int         `json:"port"`
	RetainArtifacts                 int         `json:"retainArtifacts"`
	StatusVisible                   bool        `json:"statusVisible"`
	Desired                         Config      `json:"desired"`
	Active                          *Config     `json:"-"`
	Maintenance                     bool        `json:"maintenance"`
}

func (a Application) Prefix() string { return "/" + a.Environment + "/" + a.Key + "/" }
func (s *Store) DataDir() string     { return s.vault.dir }

var ErrActive = errors.New("stop the application before deleting it")

// DeleteApplication removes an inactive application and all launcher-owned
// records for it in one transaction. The returned deployments identify release
// directories that can be removed after the transaction commits.
func (s *Store) DeleteApplication(actor, env, key string) ([]Deployment, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var active sql.NullString
	var stopping bool
	var pid int
	err = tx.QueryRow("SELECT active,stopping,pid FROM applications WHERE environment=? AND key=?", env, key).Scan(&active, &stopping, &pid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMissing
	}
	if err != nil {
		return nil, err
	}
	var pending int
	if err = tx.QueryRow("SELECT COUNT(*) FROM process_cleanup WHERE environment=? AND app=?", env, key).Scan(&pending); err != nil {
		return nil, err
	}
	if active.Valid || stopping || pid != 0 || pending != 0 {
		return nil, ErrActive
	}
	rows, err := tx.Query("SELECT id,actor,installed,config FROM deployments WHERE environment=? AND app=? ORDER BY id DESC", env, key)
	if err != nil {
		return nil, err
	}
	var deployments []Deployment
	for rows.Next() {
		var d Deployment
		var data string
		if err = rows.Scan(&d.ID, &d.Actor, &d.Installed, &data); err != nil {
			rows.Close()
			return nil, err
		}
		if err = json.Unmarshal([]byte(data), &d.Config); err != nil {
			rows.Close()
			return nil, err
		}
		d.Release = d.Config.Release
		deployments = append(deployments, d)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	owner := env + "/" + key
	statements := []struct {
		query string
		args  []any
	}{
		{query: "DELETE FROM deliveries WHERE incident IN (SELECT id FROM incidents WHERE environment=? AND app=?)", args: []any{env, key}},
		{query: "DELETE FROM incidents WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM temporary_bans WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM secret_grants WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM process_cleanup WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM deployments WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM maintenance_windows WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM routing WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM secrets WHERE scope='process' AND owner=?", args: []any{owner}},
		{query: "DELETE FROM traffic_policy WHERE scope=?", args: []any{owner}},
		{query: "DELETE FROM traffic_policy_revisions WHERE scope=?", args: []any{owner}},
		{query: "DELETE FROM error_pages WHERE scope=?", args: []any{owner}},
		{query: "DELETE FROM placeholders WHERE environment=? AND app=?", args: []any{env, key}},
		{query: "DELETE FROM applications WHERE environment=? AND key=?", args: []any{env, key}},
	}
	for _, stmt := range statements {
		if _, err = tx.Exec(stmt.query, stmt.args...); err != nil {
			return nil, err
		}
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'application.delete',?)", actor, owner); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return deployments, nil
}

const applicationColumns = "environment,key,display_name,COALESCE(port,0),last_log_slot,retain_artifacts,status_visible,desired,COALESCE(active,''),maintenance,pid,started,executable,secret_revision,applied_revision,active_port,job,supervision,recovery,stopping,COALESCE(resume_config,'')"

func scanApplication(row interface{ Scan(...any) error }) (Application, error) {
	var a Application
	var desired, active, supervision, recovery, resume string
	if err := row.Scan(&a.Environment, &a.Key, &a.DisplayName, &a.Port, &a.LastLogSlot, &a.RetainArtifacts, &a.StatusVisible, &desired, &active, &a.Maintenance, &a.Process.PID, &a.Process.Started, &a.Process.Executable, &a.SecretRevision, &a.AppliedRevision, &a.Process.Port, &a.Process.Job, &supervision, &recovery, &a.Stopping, &resume); err != nil {
		return Application{}, err
	}
	a.Supervision = Supervision{Failures: 3, Backoff: 10, Limit: 3}
	if err := json.Unmarshal([]byte(supervision), &a.Supervision); err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal([]byte(recovery), &a.Recovery); err != nil {
		return Application{}, err
	}
	if err := json.Unmarshal([]byte(desired), &a.Desired); err != nil {
		return Application{}, err
	}
	if resume != "" {
		if err := json.Unmarshal([]byte(resume), &a.Resume); err != nil {
			return Application{}, err
		}
	}
	if active != "" {
		if err := json.Unmarshal([]byte(active), &a.Active); err != nil {
			return Application{}, err
		}
	}
	return a, nil
}

func (s *Store) Application(env, key string) (Application, bool, error) {
	a, err := scanApplication(s.readDB.QueryRow("SELECT "+applicationColumns+" FROM applications WHERE environment=? AND key=?", env, key))
	if errors.Is(err, sql.ErrNoRows) {
		return Application{}, false, nil
	}
	if err != nil {
		return Application{}, false, err
	}
	return a, true, nil
}

func (s *Store) Applications(env string) ([]Application, error) {
	rows, err := s.readDB.Query("SELECT "+applicationColumns+" FROM applications WHERE ?='' OR environment=? ORDER BY environment,key", env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []Application{}
	for rows.Next() {
		a, err := scanApplication(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

func (s *Store) SetDisplayName(actor, env, key, name string) error {
	if !ValidDisplayName(name) {
		return ErrInvalid
	}
	return s.change(actor, "application.label", env+"/"+key, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE applications SET display_name=? WHERE environment=? AND key=?", name, env, key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}

func (s *Store) ConfigureApp(actor, env, key string, c Config, create bool) error {
	if len(c.Variables) > 64 || c.Kind != "process" && len(c.Variables) > 0 {
		return ErrInvalid
	}
	for name, value := range c.Variables {
		if !ValidVariable(name) || len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
			return ErrInvalid
		}
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	action := "application.edit"
	if create {
		action = "application.create"
	}
	return s.change(actor, action, env+"/"+key, func(tx *sql.Tx) error {
		if !create {
			// Release identity and overlap approval come exclusively from the
			// installed package. A settings edit cannot supply or erase them.
			if c.Kind == "process" {
				var raw string
				err := tx.QueryRow("SELECT desired FROM applications WHERE environment=? AND key=?", env, key).Scan(&raw)
				if errors.Is(err, sql.ErrNoRows) {
					return ErrMissing
				}
				if err != nil {
					return err
				}
				var stored Config
				if err = json.Unmarshal([]byte(raw), &stored); err != nil {
					return err
				}
				if stored.Release != nil {
					found := false
					for _, arg := range c.Args {
						if strings.HasPrefix(arg, "{release}/") {
							found = true
							break
						}
					}
					if !found {
						return ErrInvalid
					}
				}
				c.Package, c.Release, c.ReleaseParallel, c.APIVersion = stored.Package, stored.Release, stored.ReleaseParallel, stored.APIVersion
				data, err = json.Marshal(c)
				if err != nil {
					return err
				}
			}
			result, err := tx.Exec("UPDATE applications SET desired=? WHERE environment=? AND key=? AND json_extract(desired,'$.kind')=? AND (json_extract(desired,'$.release') IS NULL OR json_extract(desired,'$.kind')='process')", string(data), env, key, c.Kind)
			if err != nil {
				return err
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return ErrMissing
			}
			return nil
		}
		return insertApp(tx, env, key, string(data))
	})
}
func insertApp(tx *sql.Tx, env, key, data string) error {
	var conflict bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM routing WHERE environment=? AND app!='' AND alias=? UNION ALL SELECT 1 FROM databases WHERE environment=? AND key=?)", env, key, env, key).Scan(&conflict); err != nil {
		return err
	}
	if conflict {
		return ErrDuplicate
	}
	var base, size int
	err := tx.QueryRow("SELECT port,block_size FROM environments CROSS JOIN settings WHERE key=?", env).Scan(&base, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	var cfg Config
	if err := json.Unmarshal([]byte(data), &cfg); err != nil {
		return err
	}
	var reservation any
	if cfg.Kind == "process" {
		port := base
		for ; port < base+size; port++ {
			var used bool
			if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM applications WHERE port=? OR active_port=? UNION ALL SELECT 1 FROM process_cleanup WHERE port=?)", port, port, port).Scan(&used); err != nil {
				return err
			}
			if !used {
				break
			}
		}
		if port == base+size {
			return ErrNoPorts
		}
		reservation = port
	}
	result, err := tx.Exec("INSERT INTO applications(environment,key,port,desired) VALUES(?,?,?,?) ON CONFLICT DO NOTHING", env, key, reservation, data)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrDuplicate
	}
	return nil
}

func (s *Store) Transition(actor string, a Application, action string) error {
	return s.change(actor, "application."+action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		var active any
		if a.Active != nil {
			b, err := json.Marshal(a.Active)
			if err != nil {
				return err
			}
			active = string(b)
		}
		res, err := tx.Exec("UPDATE applications SET resume_config=CASE WHEN ? THEN NULL ELSE resume_config END,active=?,stopping=?,maintenance=?,pid=?,started=?,executable=?,applied_revision=?,active_port=?,job=?,recovery=CASE WHEN ? THEN '{}' ELSE recovery END WHERE environment=? AND key=?", a.Active != nil && action == "start", active, a.Stopping, a.Maintenance, a.Process.PID, a.Process.Started, a.Process.Executable, a.AppliedRevision, a.Process.Port, a.Process.Job, a.Active == nil, a.Environment, a.Key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}

func (c Config) CanOverlap() bool { return c.Parallel && (c.Release == nil || c.ReleaseParallel) }

// SetExecutable changes only desired settings. Running and retained versions
// keep their original executable until a separate deployment or reload.
func (s *Store) SetExecutable(actor, env, key, path string) error {
	return s.change(actor, "application.runtime", env+"/"+key, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE applications SET desired=json_set(desired,'$.path',?) WHERE environment=? AND key=? AND json_extract(desired,'$.kind')='process'", path, env, key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}

// ValidProbe keeps older path-only application definitions on HTTP.
func ValidProbe(mode, path string) bool {
	switch mode {
	case "", "http":
		return strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.ContainsAny(path, "\\?#\r\n ")
	case "tcp", "process":
		return path == ""
	default:
		return false
	}
}

// AppLabel is the part of an application a viewer can use for navigation.
// Keep configuration, log locations and process metadata out of the overview.
type AppLabel struct {
	Status      string `json:"status,omitempty"`
	Key         string `json:"key"`
	DisplayName string `json:"displayName,omitempty"`
}

func (s *Store) AppDirectory(user Identity) (map[string][]AppLabel, error) {
	rows, err := s.readDB.Query("SELECT environment,key,display_name FROM applications ORDER BY environment,key")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	directory := make(map[string][]AppLabel)
	for rows.Next() {
		var env string
		var app AppLabel
		if err := rows.Scan(&env, &app.Key, &app.DisplayName); err != nil {
			return nil, err
		}
		if user.Role(env) != "" {
			directory[env] = append(directory[env], app)
		}
	}
	return directory, rows.Err()
}
