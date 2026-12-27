package state

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
)

type AlertTarget struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Environment string `json:"environment"`
	Critical    bool   `json:"critical"`
	Status      string `json:"status"`
	Updated     int64  `json:"updated"`
}

type Incident struct {
	ID           int64  `json:"id"`
	Environment  string `json:"environment"`
	App          string `json:"app"`
	Reason       string `json:"reason"`
	Critical     bool   `json:"critical"`
	Opened       int64  `json:"opened"`
	Resolved     int64  `json:"resolved"`
	Acknowledged string `json:"acknowledged"`
	Muted        int64  `json:"muted"`
}

func (s *Store) AlertTargets() ([]AlertTarget, error) {
	rows, err := s.readDB.Query("SELECT name,kind,COALESCE(environment,''),critical,status,updated FROM alert_targets ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	targets := []AlertTarget{}
	for rows.Next() {
		var target AlertTarget
		if err = rows.Scan(&target.Name, &target.Kind, &target.Environment, &target.Critical, &target.Status, &target.Updated); err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	return targets, rows.Err()
}

func (s *Store) ConfigureAlert(actor, action string, t AlertTarget, secret []byte) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "alert."+action, t.Name, func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		switch action {
		case "save", "replace":
			var exists bool
			if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM alert_targets WHERE name=?)", t.Name).Scan(&exists); err != nil {
				return err
			}
			if exists && action == "save" {
				return ErrDuplicate
			}
			if !exists && action == "replace" {
				return ErrMissing
			}
			if len(secret) == 0 {
				return ErrInvalid
			}
			// Replacing a target cancels its queued deliveries before changing credentials.
			if _, err = tx.Exec("DELETE FROM deliveries WHERE target=?", t.Name); err != nil {
				return err
			}
			_, err = tx.Exec(`INSERT INTO alert_targets(name,kind,environment,critical) VALUES(?,?,NULLIF(?,''),?)
 ON CONFLICT(name) DO UPDATE SET kind=excluded.kind,environment=excluded.environment,critical=excluded.critical,status='',updated=0`, t.Name, t.Kind, t.Environment, t.Critical)
			if err != nil {
				return ErrInvalid
			}
			return s.vault.put(tx, ref{"alert", "launcher", t.Name}, secret)
		case "remove":
			if _, err = tx.Exec("DELETE FROM secrets WHERE scope='alert' AND owner='launcher' AND field=?", t.Name); err != nil {
				return err
			}
			res, err = tx.Exec("DELETE FROM alert_targets WHERE name=?", t.Name)
		case "test":
			res, err = tx.Exec("INSERT INTO deliveries(target,event) SELECT name,'test' FROM alert_targets WHERE name=?", t.Name)
		default:
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrMissing
		}
		return nil
	})
}

func enqueue(tx *sql.Tx, id int64, event string) error {
	_, err := tx.Exec(`INSERT INTO deliveries(target,event,incident)
 SELECT t.name,?,i.id FROM alert_targets t JOIN incidents i ON i.id=?
 WHERE (t.environment IS NULL OR t.environment=i.environment) AND (t.critical=0 OR i.critical=1)`, event, id)
	return err
}

// Report coalesces repeated signals into a single open incident. The queue
// and incident transition commit together. No network call runs on this path.
func (s *Store) Report(i Incident, failed bool, now time.Time) error {
	var exists bool
	if err := s.readDB.QueryRow("SELECT EXISTS(SELECT 1 FROM incidents WHERE environment=? AND app=? AND reason=? AND resolved=0)", i.Environment, i.App, i.Reason).Scan(&exists); err != nil {
		return err
	}
	if exists == failed {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRow("SELECT id FROM incidents WHERE environment=? AND app=? AND reason=? AND resolved=0", i.Environment, i.App, i.Reason).Scan(&i.ID)
	if errors.Is(err, sql.ErrNoRows) {
		if !failed {
			return nil
		}
		res, err := tx.Exec("INSERT INTO incidents(environment,app,reason,critical,opened,reminder) VALUES(?,?,?,?,?,?)", i.Environment, i.App, i.Reason, i.Critical, now.Unix(), now.Add(time.Hour).Unix())
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if err = enqueue(tx, id, "opened"); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		if failed {
			return nil
		}
		if _, err = tx.Exec("UPDATE incidents SET resolved=? WHERE id=?", now.Unix(), i.ID); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM deliveries WHERE incident=? AND event='reminder'", i.ID); err != nil {
			return err
		}
		if err = enqueue(tx, i.ID, "recovered"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Remind(now time.Time) error {
	var due bool
	if err := s.readDB.QueryRow("SELECT EXISTS(SELECT 1 FROM incidents WHERE resolved=0 AND acknowledged='' AND muted<=? AND reminder<=?)", now.Unix(), now.Unix()).Scan(&due); err != nil {
		return err
	}
	if !due {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO deliveries(target,event,incident)
 SELECT t.name,'reminder',i.id FROM alert_targets t JOIN incidents i ON i.resolved=0
 WHERE (t.environment IS NULL OR t.environment=i.environment) AND (t.critical=0 OR i.critical=1)
 AND i.acknowledged='' AND i.muted<=? AND i.reminder<=?
 AND (i.reason!='Application health check failed' OR (
 NOT EXISTS (SELECT 1 FROM applications a WHERE a.environment=i.environment AND a.key=i.app AND (a.maintenance OR a.active IS NULL))
 AND NOT EXISTS (SELECT 1 FROM maintenance_windows w WHERE w.environment=i.environment AND (w.app='' OR w.app=i.app) AND w.starts<=?)))`, now.Unix(), now.Unix(), now.Unix())
	if err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE incidents SET reminder=? WHERE resolved=0 AND acknowledged='' AND muted<=? AND reminder<=?", now.Add(time.Hour).Unix(), now.Unix(), now.Unix())
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) Incidents(u Identity) ([]Incident, error) {
	rows, err := s.readDB.Query(`SELECT id,environment,app,reason,critical,opened,resolved,acknowledged,muted FROM incidents
 WHERE ? OR environment IN (SELECT environment FROM roles WHERE username=? AND role IN ('admin','operator'))
 ORDER BY resolved=0 DESC,id DESC LIMIT 200`, u.Global, u.Username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Incident{}
	for rows.Next() {
		var i Incident
		if err = rows.Scan(&i.ID, &i.Environment, &i.App, &i.Reason, &i.Critical, &i.Opened, &i.Resolved, &i.Acknowledged, &i.Muted); err != nil {
			return nil, err
		}
		list = append(list, i)
	}
	return list, rows.Err()
}
func (s *Store) ActOnIncident(u Identity, env string, id int64, action string) error {
	if u.Role(env) != "admin" && u.Role(env) != "operator" {
		return ErrInvalid
	}
	return s.change(u.Username, "incident."+action, env+"/"+strconv.FormatInt(id, 10), func(tx *sql.Tx) error {
		return incidentAction(tx, u.Username, env, id, action)
	})
}

func incidentAction(tx *sql.Tx, actor, env string, id int64, action string) error {
	var res sql.Result
	var err error
	switch action {
	case "acknowledge":
		res, err = tx.Exec("UPDATE incidents SET acknowledged=? WHERE id=? AND environment=? AND resolved=0 AND acknowledged=''", actor, id, env)
	case "silence":
		res, err = tx.Exec("UPDATE incidents SET muted=? WHERE id=? AND environment=? AND resolved=0 AND acknowledged=''", time.Now().Add(time.Hour).Unix(), id, env)
	default:
		return ErrInvalid
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrMissing
	}
	_, err = tx.Exec("DELETE FROM deliveries WHERE incident=? AND event='reminder'", id)
	return err
}

type Delivery struct {
	ID          int64  `json:"-"`
	Name        string `json:"-"`
	Kind        string `json:"-"`
	Secret      []byte `json:"-"`
	Event       string `json:"event"`
	Incident    int64  `json:"incident"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Reason      string `json:"reason"`
	Critical    bool   `json:"critical"`
}

func (s *Store) NextDelivery(now time.Time) (Delivery, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()
	var d Delivery
	tx, err := s.db.Begin()
	if err != nil {
		return d, err
	}
	defer tx.Rollback()
	err = tx.QueryRow(`SELECT d.id,t.name,t.kind,d.event,COALESCE(i.id,0),COALESCE(i.environment,''),COALESCE(i.app,''),COALESCE(i.reason,''),COALESCE(i.critical,0)
 FROM deliveries d JOIN alert_targets t ON t.name=d.target LEFT JOIN incidents i ON i.id=d.incident
 WHERE d.due<=? AND NOT EXISTS(SELECT 1 FROM deliveries p WHERE p.target=d.target AND p.id<d.id)
 ORDER BY d.id LIMIT 1`, now.Unix()).Scan(&d.ID, &d.Name, &d.Kind, &d.Event, &d.Incident, &d.Environment, &d.App, &d.Reason, &d.Critical)
	if err != nil {
		return d, err
	}
	d.Secret, err = s.vault.get(tx, ref{"alert", "launcher", d.Name})
	return d, err
}

// NextDeliveries returns up to limit due head-of-queue deliveries for targets
// not listed in exclude, ordered by delivery ID.
func (s *Store) NextDeliveries(now time.Time, exclude []string, limit int) ([]Delivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	query := `SELECT d.id,t.name,t.kind,d.event,COALESCE(i.id,0),COALESCE(i.environment,''),COALESCE(i.app,''),COALESCE(i.reason,''),COALESCE(i.critical,0)
 FROM deliveries d JOIN alert_targets t ON t.name=d.target LEFT JOIN incidents i ON i.id=d.incident
 WHERE d.due<=? AND NOT EXISTS(SELECT 1 FROM deliveries p WHERE p.target=d.target AND p.id<d.id)`
	args := make([]any, 0, 2+len(exclude))
	args = append(args, now.Unix())
	if len(exclude) > 0 {
		query += " AND d.target NOT IN (" + strings.Repeat("?,", len(exclude)-1) + "?)"
		for _, target := range exclude {
			args = append(args, target)
		}
	}
	query += " ORDER BY d.id LIMIT ?"
	args = append(args, limit)
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	var list []Delivery
	for rows.Next() {
		var d Delivery
		if err = rows.Scan(&d.ID, &d.Name, &d.Kind, &d.Event, &d.Incident, &d.Environment, &d.App, &d.Reason, &d.Critical); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, d)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Secret, err = s.vault.get(tx, ref{"alert", "launcher", list[i].Name})
		if err != nil {
			return nil, err
		}
	}
	return list, nil
}
func (s *Store) FinishDelivery(d Delivery, ok bool, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	status := "sent"
	if !ok {
		status = "failed"
	}
	if _, err = tx.Exec("UPDATE alert_targets SET status=?,updated=? WHERE name=? AND EXISTS(SELECT 1 FROM deliveries WHERE id=?)", status, now.Unix(), d.Name, d.ID); err != nil {
		return err
	}
	if ok {
		_, err = tx.Exec("DELETE FROM deliveries WHERE id=?", d.ID)
	} else {
		if _, err = tx.Exec("UPDATE deliveries SET attempts=attempts+1,due=? WHERE id=?", now.Add(time.Minute).Unix(), d.ID); err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM deliveries WHERE id=? AND attempts>=3", d.ID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
