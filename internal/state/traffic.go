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
	Source      string `json:"source"`
	RuleID      string `json:"ruleId,omitempty"`
	Score       int    `json:"score,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Actor       string `json:"actor,omitempty"`
}

func (s *Store) RecentBans(since int64) ([]Ban, error) {
	rows, err := s.readDB.Query("SELECT id,environment,app,address,expires,level,source,rule_id,score,reason,actor FROM temporary_bans WHERE expires>?", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Ban
	for rows.Next() {
		var b Ban
		if err = rows.Scan(&b.ID, &b.Environment, &b.App, &b.Address, &b.Expires, &b.Level, &b.Source, &b.RuleID, &b.Score, &b.Reason, &b.Actor); err != nil {
			return nil, err
		}
		if b.Source == "" {
			b.Source = "auto"
		}
		list = append(list, b)
	}
	return list, rows.Err()
}
func (s *Store) Ban(b Ban) error {
	if b.Source == "" {
		b.Source = "auto"
	}
	actor := "launcher"
	if b.Source == "manual" && b.Actor != "" {
		actor = b.Actor
	}
	return s.change(actor, "traffic.ban", b.Environment+"/"+b.App+"/"+b.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO temporary_bans(id,environment,app,address,expires,level,source,rule_id,score,reason,actor) VALUES(?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(environment,app,address) DO UPDATE SET id=excluded.id,expires=excluded.expires,level=excluded.level,source=excluded.source,rule_id=excluded.rule_id,score=excluded.score,reason=excluded.reason,actor=excluded.actor`,
			b.ID, b.Environment, b.App, b.Address, b.Expires, b.Level, b.Source, b.RuleID, b.Score, b.Reason, b.Actor)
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
func (s *Store) UnbanMany(actor, target string, bans []Ban) error {
	if len(bans) == 0 {
		return nil
	}
	return s.change(actor, "traffic.unban", target, func(tx *sql.Tx) error {
		for _, b := range bans {
			if _, err := tx.Exec("DELETE FROM temporary_bans WHERE id=? AND environment=? AND app=?", b.ID, b.Environment, b.App); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *Store) ExpireBans(since int64) error {
	_, err := s.db.Exec("DELETE FROM temporary_bans WHERE expires<=?", since)
	return err
}

type Acknowledgment struct {
	Environment    string `json:"environment"`
	App            string `json:"app"`
	Rule           string `json:"rule"`
	Path           string `json:"path"`
	Actor          string `json:"actor"`
	AcknowledgedAt int64  `json:"acknowledgedAt"`
	Note           string `json:"note,omitempty"`
}

func (s *Store) Acknowledgments() ([]Acknowledgment, error) {
	rows, err := s.readDB.Query("SELECT environment,app,rule,path,actor,acknowledged_at,note FROM traffic_acknowledgments ORDER BY acknowledged_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Acknowledgment{}
	for rows.Next() {
		var a Acknowledgment
		if err = rows.Scan(&a.Environment, &a.App, &a.Rule, &a.Path, &a.Actor, &a.AcknowledgedAt, &a.Note); err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, rows.Err()
}

func (s *Store) SaveAcknowledgment(a Acknowledgment) error {
	return s.change(a.Actor, "traffic.acknowledge", a.Environment+"/"+a.App+"/"+a.Rule, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO traffic_acknowledgments(environment,app,rule,path,actor,acknowledged_at,note) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(environment,app,rule,path) DO UPDATE SET actor=excluded.actor,acknowledged_at=excluded.acknowledged_at,note=excluded.note`,
			a.Environment, a.App, a.Rule, a.Path, a.Actor, a.AcknowledgedAt, a.Note)
		return err
	})
}

func (s *Store) DeleteAcknowledgment(actor, env, app, rule, path string) error {
	return s.change(actor, "traffic.unacknowledge", env+"/"+app+"/"+rule, func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM traffic_acknowledgments WHERE environment=? AND app=? AND rule=? AND path=?", env, app, rule, path)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
