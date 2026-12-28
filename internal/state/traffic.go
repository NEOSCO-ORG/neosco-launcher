package state

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
)

const PolicyRevisionRetention = 50

var challengeKeyRef = ref{"traffic", "launcher", "challenge-key"}

// ChallengeKey returns the launcher's persisted 32-byte HMAC signing key for
// PoW challenges and clearance cookies, generating and sealing a new key in
// the vault on first use.
func (s *Store) ChallengeKey() ([]byte, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()

	rtx, err := s.readDB.Begin()
	if err != nil {
		return nil, err
	}
	key, err := s.vault.get(rtx, challengeKeyRef)
	_ = rtx.Rollback()
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	key, err = s.vault.get(tx, challengeKeyRef)
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	key = make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	if err = s.vault.put(tx, challengeKeyRef, key); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return key, nil
}

type PolicyRevision struct {
	ID               int64  `json:"id"`
	Scope            string `json:"scope"`
	Version          int    `json:"version"`
	Actor            string `json:"actor"`
	CreatedAt        string `json:"createdAt"`
	Action           string `json:"action"`
	RestoredFrom     int    `json:"restoredFrom,omitempty"`
	PreviousSettings string `json:"previousSettings"`
	Settings         string `json:"settings"`
}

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
	_, err := s.SavePolicyRevision(actor, scope, settings, "save", 0)
	return err
}

func (s *Store) SavePolicyRevision(actor, scope, settings, action string, restoredFrom int) (PolicyRevision, error) {
	if action != "save" && action != "rollback" {
		return PolicyRevision{}, ErrInvalid
	}
	if action == "rollback" && restoredFrom <= 0 {
		return PolicyRevision{}, ErrInvalid
	}
	if action == "save" && restoredFrom != 0 {
		return PolicyRevision{}, ErrInvalid
	}
	if settings == "" {
		settings = "{}"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return PolicyRevision{}, err
	}
	defer tx.Rollback()

	previous := "{}"
	if err = tx.QueryRow("SELECT settings FROM traffic_policy WHERE scope=?", scope).Scan(&previous); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PolicyRevision{}, err
	}

	var maxVersion int
	if err = tx.QueryRow("SELECT COALESCE(MAX(version), 0) FROM traffic_policy_revisions WHERE scope=?", scope).Scan(&maxVersion); err != nil {
		return PolicyRevision{}, err
	}
	nextVersion := maxVersion + 1

	if settings == "{}" {
		if _, err = tx.Exec("DELETE FROM traffic_policy WHERE scope=?", scope); err != nil {
			return PolicyRevision{}, err
		}
	} else {
		if _, err = tx.Exec("INSERT INTO traffic_policy VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET settings=excluded.settings", scope, settings); err != nil {
			return PolicyRevision{}, err
		}
	}

	var restoredArg any
	if restoredFrom > 0 {
		restoredArg = restoredFrom
	}
	res, err := tx.Exec(
		`INSERT INTO traffic_policy_revisions(scope,version,actor,action,restored_from,previous_settings,settings)
		 VALUES(?,?,?,?,?,?,?)`,
		scope, nextVersion, actor, action, restoredArg, previous, settings,
	)
	if err != nil {
		return PolicyRevision{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return PolicyRevision{}, err
	}
	var createdAt string
	if err = tx.QueryRow("SELECT created_at FROM traffic_policy_revisions WHERE id=?", id).Scan(&createdAt); err != nil {
		return PolicyRevision{}, err
	}

	if _, err = tx.Exec(
		`DELETE FROM traffic_policy_revisions
		 WHERE scope=? AND version <= (
		  SELECT version FROM traffic_policy_revisions
		  WHERE scope=? ORDER BY version DESC LIMIT 1 OFFSET ?
		 )`,
		scope, scope, PolicyRevisionRetention,
	); err != nil {
		return PolicyRevision{}, err
	}

	auditAction := "traffic.configure"
	auditTarget := fmt.Sprintf("%s#v%d", scope, nextVersion)
	if action == "rollback" {
		auditAction = "traffic.rollback"
		auditTarget = fmt.Sprintf("%s#v%d<-v%d", scope, nextVersion, restoredFrom)
	}
	if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES(?,?,?)", actor, auditAction, auditTarget); err != nil {
		return PolicyRevision{}, err
	}
	if err = tx.Commit(); err != nil {
		return PolicyRevision{}, err
	}
	return PolicyRevision{
		ID:               id,
		Scope:            scope,
		Version:          nextVersion,
		Actor:            actor,
		CreatedAt:        createdAt,
		Action:           action,
		RestoredFrom:     restoredFrom,
		PreviousSettings: previous,
		Settings:         settings,
	}, nil
}

func (s *Store) PolicyRevisions(scope string, limit int) ([]PolicyRevision, error) {
	if limit <= 0 || limit > PolicyRevisionRetention {
		limit = PolicyRevisionRetention
	}
	rows, err := s.readDB.Query(
		`SELECT id,scope,version,actor,created_at,action,COALESCE(restored_from,0),previous_settings,settings
		 FROM traffic_policy_revisions
		 WHERE scope=?
		 ORDER BY version DESC
		 LIMIT ?`,
		scope, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []PolicyRevision{}
	for rows.Next() {
		var rev PolicyRevision
		if err = rows.Scan(&rev.ID, &rev.Scope, &rev.Version, &rev.Actor, &rev.CreatedAt, &rev.Action, &rev.RestoredFrom, &rev.PreviousSettings, &rev.Settings); err != nil {
			return nil, err
		}
		list = append(list, rev)
	}
	return list, rows.Err()
}

func (s *Store) PolicyRevision(scope string, version int) (PolicyRevision, error) {
	var rev PolicyRevision
	err := s.readDB.QueryRow(
		`SELECT id,scope,version,actor,created_at,action,COALESCE(restored_from,0),previous_settings,settings
		 FROM traffic_policy_revisions
		 WHERE scope=? AND version=?`,
		scope, version,
	).Scan(&rev.ID, &rev.Scope, &rev.Version, &rev.Actor, &rev.CreatedAt, &rev.Action, &rev.RestoredFrom, &rev.PreviousSettings, &rev.Settings)
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyRevision{}, ErrMissing
	}
	return rev, err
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
