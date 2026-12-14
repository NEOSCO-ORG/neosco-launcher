package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

type Config struct {
	WorkingDir      string     `json:"workingDir,omitempty"`
	DataDir         string     `json:"dataDir,omitempty"`
	Logging         *LogPolicy `json:"logging,omitempty"`
	Package         string     `json:"package,omitempty"`
	ReleaseParallel bool       `json:"releaseParallel,omitempty"`
	Parallel        bool       `json:"parallel,omitempty"`
	Release         *Release   `json:"release,omitempty"`
	Args            []string   `json:"args,omitempty"`
	Probe           string     `json:"probe,omitempty"`
	Health          string     `json:"health,omitempty"`
	Kind            string     `json:"kind"`
	Path            string     `json:"path"`
	API             string     `json:"api,omitempty"`
	SPA             bool       `json:"spa,omitempty"`
}
type Process struct {
	Job        string
	Port       int
	PID        int
	Started    int64
	Executable string
}
type Application struct {
	Resume                          *Config     `json:"-"`
	Stopping                        bool        `json:"-"`
	Supervision                     Supervision `json:"-"`
	Recovery                        Recovery    `json:"-"`
	SecretRevision, AppliedRevision int         `json:"-"`
	Process                         Process     `json:"-"`
	Environment                     string      `json:"environment"`
	Key                             string      `json:"key"`
	Port                            int         `json:"port"`
	RetainArtifacts                 int         `json:"retainArtifacts"`
	StatusVisible                   bool        `json:"statusVisible"`
	Desired                         Config      `json:"desired"`
	Active                          *Config     `json:"-"`
	Maintenance                     bool        `json:"maintenance"`
}

func (a Application) Prefix() string { return "/" + a.Environment + "/" + a.Key + "/" }
func (s *Store) DataDir() string     { return s.vault.dir }

func (s *Store) Applications(env string) ([]Application, error) {
	rows, err := s.db.Query("SELECT environment,key,port,retain_artifacts,status_visible,desired,COALESCE(active,''),maintenance,pid,started,executable,secret_revision,applied_revision,active_port,job,supervision,recovery,stopping,COALESCE(resume_config,'') FROM applications WHERE ?='' OR environment=? ORDER BY environment,key", env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []Application{}
	for rows.Next() {
		var a Application
		var desired, active, supervision, recovery, resume string
		if err = rows.Scan(&a.Environment, &a.Key, &a.Port, &a.RetainArtifacts, &a.StatusVisible, &desired, &active, &a.Maintenance, &a.Process.PID, &a.Process.Started, &a.Process.Executable, &a.SecretRevision, &a.AppliedRevision, &a.Process.Port, &a.Process.Job, &supervision, &recovery, &a.Stopping, &resume); err != nil {
			return nil, err
		}
		a.Supervision = Supervision{Failures: 3, Backoff: 10, Limit: 3}
		if err = json.Unmarshal([]byte(supervision), &a.Supervision); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(recovery), &a.Recovery); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(desired), &a.Desired); err != nil {
			return nil, err
		}
		if resume != "" {
			if err = json.Unmarshal([]byte(resume), &a.Resume); err != nil {
				return nil, err
			}
		}
		if active != "" {
			if err = json.Unmarshal([]byte(active), &a.Active); err != nil {
				return nil, err
			}
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

func (s *Store) ConfigureApp(actor, env, key string, c Config, create bool) error {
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
				c.Package, c.Release, c.ReleaseParallel = stored.Package, stored.Release, stored.ReleaseParallel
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
	var base int
	err := tx.QueryRow("SELECT port FROM environments WHERE key=?", env).Scan(&base)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMissing
	}
	if err != nil {
		return err
	}
	port := base
	for ; port < base+BlockSize; port++ {
		var used bool
		if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM applications WHERE port=? OR active_port=? UNION ALL SELECT 1 FROM process_cleanup WHERE port=?)", port, port, port).Scan(&used); err != nil {
			return err
		}
		if !used {
			break
		}
	}
	if port == base+BlockSize {
		return ErrNoPorts
	}
	result, err := tx.Exec("INSERT INTO applications(environment,key,port,desired) VALUES(?,?,?,?) ON CONFLICT DO NOTHING", env, key, port, data)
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
