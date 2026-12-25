package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
)

type Release struct {
	Required   []string `json:"required,omitempty"`
	Source     string   `json:"source"`
	Repository string   `json:"repository"`
	Channel    string   `json:"channel"`
	Component  string   `json:"component"`
	Variant    string   `json:"variant"`
	Version    string   `json:"version"`
	SHA        string   `json:"sha256"`
	Commit     string   `json:"commit"`
}

func (r Release) SameBinding(other Release) bool {
	return slices.Equal(r.Required, other.Required) && r.Source == other.Source && r.Repository == other.Repository && r.Component == other.Component && r.Variant == other.Variant && r.Channel == other.Channel
}

func (r Release) Equal(other Release) bool {
	return r.SameBinding(other) && r.Version == other.Version && r.SHA == other.SHA && r.Commit == other.Commit
}

type Deployment struct {
	ID        int64    `json:"id"`
	Actor     string   `json:"actor"`
	Installed string   `json:"installed"`
	Release   *Release `json:"release,omitempty"`
	Config    Config   `json:"-"`
}

// InstalledUnchanged prevents a lifecycle action from applying edited
// launch settings or a new set of secret grants to an installed package.
func (a Application) InstalledUnchanged(history []Deployment) bool {
	return len(history) > 0 && a.Desired.Release != nil && a.SecretRevision == a.AppliedRevision &&
		reflect.DeepEqual(history[0].Config, a.Desired)
}

func (s *Store) History(env, app string) ([]Deployment, error) {
	limit := 3
	err := s.readDB.QueryRow("SELECT retain_artifacts FROM applications WHERE environment=? AND key=?", env, app).Scan(&limit)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	rows, err := s.readDB.Query("SELECT id,actor,installed,config FROM deployments WHERE environment=? AND app=? ORDER BY id DESC LIMIT ?", env, app, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Deployment{}
	for rows.Next() {
		var d Deployment
		var data string
		if err = rows.Scan(&d.ID, &d.Actor, &d.Installed, &data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(data), &d.Config); err != nil {
			return nil, err
		}
		d.Release = d.Config.Release
		items = append(items, d)
	}
	return items, rows.Err()
}

func (s *Store) EnvironmentHistory(env string) (map[string][]Deployment, error) {
	rows, err := s.readDB.Query(`SELECT app,id,actor,installed,config FROM (
 SELECT d.app,d.id,d.actor,d.installed,d.config,a.retain_artifacts,
  ROW_NUMBER() OVER (PARTITION BY d.app ORDER BY d.id DESC) AS rn
 FROM deployments d
 JOIN applications a ON a.environment=d.environment AND a.key=d.app
 WHERE d.environment=?
) WHERE rn<=retain_artifacts ORDER BY app,id DESC`, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	history := map[string][]Deployment{}
	for rows.Next() {
		var app, data string
		var d Deployment
		if err = rows.Scan(&app, &d.ID, &d.Actor, &d.Installed, &data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal([]byte(data), &d.Config); err != nil {
			return nil, err
		}
		d.Release = d.Config.Release
		history[app] = append(history[app], d)
	}
	return history, rows.Err()
}

// SetRetention updates the retained version count and returns deployment
// records removed from history so installed directories can be cleaned up.
func (s *Store) SetRetention(actor, env, key string, retain int) ([]Deployment, error) {
	if retain < 1 || retain > 50 {
		return nil, ErrInvalid
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE applications SET retain_artifacts=? WHERE environment=? AND key=?", retain, env, key)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrMissing
	}
	rows, err := tx.Query("SELECT id,actor,installed,config FROM deployments WHERE environment=? AND app=? ORDER BY id DESC", env, key)
	if err != nil {
		return nil, err
	}
	var items []Deployment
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
		items = append(items, d)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	var removed []Deployment
	if len(items) > retain {
		removed = items[retain:]
		if _, err = tx.Exec("DELETE FROM deployments WHERE environment=? AND app=? AND id<=?", env, key, removed[0].ID); err != nil {
			return nil, err
		}
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,'application.retention',?)", actor, env+"/"+key); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return removed, nil
}

// Publish verifies that the authenticated account and the source revision are
// still current in the same transaction that moves the active pointer.
func (s *Store) Publish(actor Identity, a Application, src Source, action string, create bool) error {
	payload, err := json.Marshal(a.Desired)
	if err != nil {
		return err
	}
	return s.change(actor.Username, "deployment."+action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		return publish(tx, actor, a, src, string(payload), create)
	})
}

type Publication struct {
	Actor  Identity
	Source Source
	Action string
}

func publish(tx *sql.Tx, actor Identity, a Application, src Source, payload string, create bool) error {
	var current bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users,sources WHERE users.username=? AND users.revision=? AND users.disabled=0 AND sources.environment=? AND sources.name=? AND sources.revision=?
 AND (users.global_admin=1 OR (?=0 AND EXISTS (
 SELECT 1 FROM roles WHERE roles.username=users.username AND roles.environment=sources.environment
 AND role IN ('admin','operator')))))`, actor.Username, actor.Revision, a.Environment, src.Name, src.Revision, create).Scan(&current); err != nil {
		return err
	}
	if !current {
		return ErrStale
	}
	var stable bool
	if err := tx.QueryRow("SELECT stable_only FROM environments WHERE key=?", a.Environment).Scan(&stable); err != nil {
		return err
	}
	if stable && a.Desired.Release.Channel != "stable" {
		return ErrChannel
	}
	if create {
		if err := insertApp(tx, a.Environment, a.Key, string(payload)); err != nil {
			return err
		}
	}
	var previous sql.NullString
	if err := tx.QueryRow("SELECT active FROM applications WHERE environment=? AND key=?", a.Environment, a.Key).Scan(&previous); err != nil {
		return err
	}
	var total int
	if err := tx.QueryRow("SELECT count(*) FROM deployments WHERE environment=? AND app=?", a.Environment, a.Key).Scan(&total); err != nil {
		return err
	}
	insert := func(data string) error {
		_, err := tx.Exec("INSERT INTO deployments(environment,app,actor,config) VALUES(?,?,?,?)", a.Environment, a.Key, actor.Username, data)
		return err
	}
	if total == 0 && previous.Valid {
		if err := insert(previous.String); err != nil {
			return err
		}
	}
	if err := insert(string(payload)); err != nil {
		return err
	}
	var retain int
	if err := tx.QueryRow("SELECT retain_artifacts FROM applications WHERE environment=? AND key=?", a.Environment, a.Key).Scan(&retain); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM deployments WHERE environment=? AND app=? AND id NOT IN (
 SELECT id FROM deployments WHERE environment=? AND app=? ORDER BY id DESC LIMIT ?)`, a.Environment, a.Key, a.Environment, a.Key, retain); err != nil {
		return err
	}
	result, err := tx.Exec("UPDATE applications SET resume_config=NULL,desired=?,active=? WHERE environment=? AND key=?", string(payload), string(payload), a.Environment, a.Key)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("application missing at publication")
	}
	return nil
}

var ErrChannel = errors.New("this environment accepts stable releases only")

func (s *Store) CheckChannel(env, channel string) error {
	var stable bool
	if err := s.readDB.QueryRow("SELECT stable_only FROM environments WHERE key=?", env).Scan(&stable); err != nil {
		return err
	}
	if stable && channel != "stable" {
		return ErrChannel
	}
	return nil
}
