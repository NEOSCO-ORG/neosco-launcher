package state

import (
	"crypto/rand"
	"database/sql"
)

type Window struct {
	ID          string `json:"id"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Starts      int64  `json:"starts"`
	Ends        int64  `json:"ends"`
	Waiting     bool   `json:"waiting"`
}

func (s *Store) Windows() ([]Window, error) {
	rows, err := s.readDB.Query("SELECT id,environment,app,starts,ends,waiting FROM maintenance_windows ORDER BY starts,environment,app,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Window{}
	for rows.Next() {
		var w Window
		if err = rows.Scan(&w.ID, &w.Environment, &w.App, &w.Starts, &w.Ends, &w.Waiting); err != nil {
			return nil, err
		}
		list = append(list, w)
	}
	return list, rows.Err()
}
func (s *Store) ScheduleWindows(actor, env string, apps []string, start, end int64) error {
	if start < 1 || end <= start || end > 253402300799 || len(apps) == 0 {
		return ErrInvalid
	}
	return s.change(actor, "maintenance.schedule", env, func(tx *sql.Tx) error {
		seen := map[string]bool{}
		for _, key := range apps {
			if seen[key] || key == "" && len(apps) != 1 {
				return ErrInvalid
			}
			seen[key] = true
			id := rand.Text()
			res, err := tx.Exec(`INSERT INTO maintenance_windows(id,environment,app,starts,ends)
 SELECT ?,environment,app,?,? FROM routing WHERE environment=? AND app=?`, id, start, end, env, key)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrMissing
			}
			if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,?,?)", actor, "maintenance.window", env+"/"+key+"/"+id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Finish a parent window and atomically retain individual holds for apps
// that failed their readiness check. Other windows and manual holds survive.
func (s *Store) EndWindow(actor, action string, w Window, waiting []string) error {
	return s.change(actor, "maintenance."+action, w.Environment+"/"+w.App+"/"+w.ID, func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM maintenance_windows WHERE id=? AND environment=?", w.ID, w.Environment)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		for _, app := range waiting {
			if _, err = tx.Exec("INSERT INTO maintenance_windows VALUES(?,?,?,?,?,1)", rand.Text(), w.Environment, app, w.Starts, w.Ends); err != nil {
				return err
			}
		}
		return nil
	})
}
