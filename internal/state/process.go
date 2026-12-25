package state

import (
	"database/sql"
	"encoding/json"
	"errors"
)

func (s *Store) Pending(env, app string) (Process, error) {
	var p Process
	err := s.readDB.QueryRow("SELECT port,pid,started,executable,job FROM process_cleanup WHERE environment=? AND app=?", env, app).Scan(&p.Port, &p.PID, &p.Started, &p.Executable, &p.Job)
	if errors.Is(err, sql.ErrNoRows) {
		return Process{}, nil
	}
	return p, err
}
func (s *Store) StageProcess(actor string, a Application, action string) error {
	return s.change(actor, "process."+action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		p := a.Process
		if action == "starting" {
			_, err := tx.Exec("INSERT INTO process_cleanup(environment,app,port,pid,started,executable) VALUES(?,?,?,?,?,?)", a.Environment, a.Key, p.Port, 0, 0, "")
			return err
		}
		result, err := tx.Exec("UPDATE process_cleanup SET pid=?,started=?,executable=?,job=? WHERE environment=? AND app=? AND port=? AND pid=0", p.PID, p.Started, p.Executable, p.Job, a.Environment, a.Key, p.Port)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrStale
		}
		return nil
	})
}
func (s *Store) ClearPending(actor string, a Application, action string) error {
	return s.change(actor, "process."+action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM process_cleanup WHERE environment=? AND app=?", a.Environment, a.Key)
		return err
	})
}

// SwitchProcess atomically changes which process is routed and which one
// should be retired if the launcher exits before completing the drain.
func (s *Store) SwitchProcess(actor string, a Application, old Process, pub *Publication, recovering bool) error {
	active, err := json.Marshal(a.Active)
	if err != nil {
		return err
	}
	action := "process.switch"
	if pub != nil {
		action = "deployment." + pub.Action
	}
	return s.change(actor, action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		if pub != nil {
			if err := publish(tx, pub.Actor, a, pub.Source, string(active), false); err != nil {
				return err
			}
		}
		p := a.Process
		res, err := tx.Exec("UPDATE applications SET resume_config=NULL,active=?,last_log_slot=CASE WHEN port=? THEN 0 ELSE ? END,active_port=?,pid=?,started=?,executable=?,job=?,applied_revision=?,maintenance=?,recovery=CASE WHEN ? THEN recovery ELSE '{}' END WHERE environment=? AND key=? AND pid=? AND secret_revision=? AND stopping=0", string(active), p.Port, p.Port, p.Port, p.PID, p.Started, p.Executable, p.Job, a.AppliedRevision, a.Maintenance, recovering, a.Environment, a.Key, old.PID, a.AppliedRevision)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrStale
		}
		if old.PID == 0 || recovering {
			_, err = tx.Exec("DELETE FROM process_cleanup WHERE environment=? AND app=?", a.Environment, a.Key)
		} else {
			_, err = tx.Exec("UPDATE process_cleanup SET port=?,pid=?,started=?,executable=?,job=? WHERE environment=? AND app=?", old.Port, old.PID, old.Started, old.Executable, old.Job, a.Environment, a.Key)
		}
		return err
	})
}

func (s *Store) FreePorts(env string) ([]int, error) {
	var base int
	if err := s.readDB.QueryRow("SELECT port FROM environments WHERE key=?", env).Scan(&base); err != nil {
		return nil, err
	}
	rows, err := s.readDB.Query("SELECT port FROM applications WHERE environment=? AND port IS NOT NULL UNION SELECT active_port FROM applications WHERE environment=? UNION SELECT port FROM process_cleanup WHERE environment=?", env, env, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var p int
		if err = rows.Scan(&p); err != nil {
			return nil, err
		}
		used[p] = true
	}
	var ports []int
	for p := base; p < base+s.ports.Size; p++ {
		if !used[p] {
			ports = append(ports, p)
		}
	}
	return ports, rows.Err()
}

// BeginStop makes an explicit stop durable before the first OS signal. A
// launcher interruption must never turn an operator stop into a crash retry.
func (s *Store) BeginStop(actor string, a Application) error {
	return s.change(actor, "process.stop-requested", a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE applications SET stopping=1,recovery='{}' WHERE environment=? AND key=? AND pid=? AND started=? AND active IS NOT NULL AND pid>0 AND stopping=0", a.Environment, a.Key, a.Process.PID, a.Process.Started)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrStale
		}
		return nil
	})
}
