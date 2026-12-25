package state

import "database/sql"

func (s *Store) Policies() (map[string]string, error) {
	rows, err := s.readDB.Query("SELECT scope,settings FROM traffic_policy")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]string{}
	for rows.Next() {
		var k, v string
		if err = rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		result[k] = v
	}
	return result, rows.Err()
}
func (s *Store) SavePolicy(actor, scope, settings string) error {
	return s.change(actor, "traffic.configure", scope, func(tx *sql.Tx) error {
		if settings == "{}" {
			_, err := tx.Exec("DELETE FROM traffic_policy WHERE scope=?", scope)
			return err
		}
		_, err := tx.Exec("INSERT INTO traffic_policy VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET settings=excluded.settings", scope, settings)
		return err
	})
}

type Ban struct {
	ID          string `json:"id"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Address     string `json:"address"`
	Expires     int64  `json:"expires"`
	Level       int    `json:"level"`
}

func (s *Store) RecentBans(since int64) ([]Ban, error) {
	rows, err := s.readDB.Query("SELECT id,environment,app,address,expires,level FROM temporary_bans WHERE expires>?", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Ban
	for rows.Next() {
		var b Ban
		if err = rows.Scan(&b.ID, &b.Environment, &b.App, &b.Address, &b.Expires, &b.Level); err != nil {
			return nil, err
		}
		list = append(list, b)
	}
	return list, rows.Err()
}
func (s *Store) Ban(b Ban) error {
	return s.change("launcher", "traffic.ban", b.Environment+"/"+b.App+"/"+b.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO temporary_bans(id,environment,app,address,expires,level) VALUES(?,?,?,?,?,?)
 ON CONFLICT(environment,app,address) DO UPDATE SET id=excluded.id,expires=excluded.expires,level=excluded.level`, b.ID, b.Environment, b.App, b.Address, b.Expires, b.Level)
		return err
	})
}
func (s *Store) Unban(actor string, b Ban) error {
	return s.change(actor, "traffic.unban", b.Environment+"/"+b.App+"/"+b.ID, func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM temporary_bans WHERE id=? AND environment=? AND app=?", b.ID, b.Environment, b.App)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
func (s *Store) ExpireBans(since int64) error {
	_, err := s.db.Exec("DELETE FROM temporary_bans WHERE expires<=?", since)
	return err
}
