package state

import "database/sql"

func (s *Store) Policies() (map[string]string, error) {
	rows, err := s.db.Query("SELECT scope,settings FROM traffic_policy")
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
