package state

import (
	"database/sql"
	"time"
)

type Snapshot struct {
	Destination string    `json:"-"`
	Scheduled   bool      `json:"scheduled"`
	Wrapped     string    `json:"-"`
	ID          string    `json:"id"`
	Actor       string    `json:"actor"`
	Created     time.Time `json:"created"`
	Size        int64     `json:"size"`
	Digest      string    `json:"digest"`
	Encrypted   bool      `json:"encrypted"`
}

func (s *Store) Snapshots(env, key string) ([]Snapshot, error) {
	rows, err := s.readDB.Query("SELECT id,actor,created,size,digest,encrypted,scheduled,wrapped,destination FROM snapshots WHERE environment=? AND app=? ORDER BY rowid DESC", env, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Snapshot{}
	for rows.Next() {
		var item Snapshot
		var date string
		if err = rows.Scan(&item.ID, &item.Actor, &date, &item.Size, &item.Digest, &item.Encrypted, &item.Scheduled, &item.Wrapped, &item.Destination); err != nil {
			return nil, err
		}
		if item.Created, err = time.Parse(time.RFC3339Nano, date); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}
func (s *Store) SaveSnapshot(actor, env, key string, item Snapshot) error {
	return s.change(actor, "database.backup", env+"/"+key+"/"+item.ID, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO snapshots(id,environment,app,actor,created,size,digest,encrypted,scheduled,wrapped,destination) VALUES(?,?,?,?,?,?,?,?,?,?,?)", item.ID, env, key, actor, item.Created.UTC().Format(time.RFC3339Nano), item.Size, item.Digest, item.Encrypted, item.Scheduled, item.Wrapped, item.Destination)
		return err
	})
}

type Schedule struct {
	Env       string `json:"-"`
	Key       string `json:"-"`
	Hours     int    `json:"hours"`
	Keep      int    `json:"keep"`
	Next      int64  `json:"next"`
	Outcome   string `json:"outcome"`
	Encrypted bool   `json:"encrypted"`
	Recipient string `json:"-"`
	Wrapped   string `json:"-"`
}

func (s *Store) Schedule(env, key string) (Schedule, error) {
	p := Schedule{Env: env, Key: key}
	err := s.readDB.QueryRow("SELECT hours,keep,next,outcome,recipient,wrapped FROM backup_schedules WHERE environment=? AND app=?", env, key).Scan(&p.Hours, &p.Keep, &p.Next, &p.Outcome, &p.Recipient, &p.Wrapped)
	if err == sql.ErrNoRows {
		return p, nil
	}
	p.Encrypted = p.Recipient != ""
	return p, err
}
func (s *Store) SaveSchedule(actor string, p Schedule) error {
	if p.Hours < 0 || p.Hours > 8760 || p.Hours != 0 && (p.Keep < 1 || p.Keep > 365 || p.Encrypted != (p.Recipient != "") || p.Encrypted != (p.Wrapped != "")) {
		return ErrInvalid
	}
	return s.change(actor, "database.schedule", p.Env+"/"+p.Key, func(tx *sql.Tx) error {
		if p.Hours == 0 {
			_, err := tx.Exec("DELETE FROM backup_schedules WHERE environment=? AND app=?", p.Env, p.Key)
			return err
		}
		_, err := tx.Exec(`INSERT INTO backup_schedules(environment,app,hours,keep,next,recipient,wrapped) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(environment,app) DO UPDATE SET hours=excluded.hours,keep=excluded.keep,next=excluded.next,outcome='',recipient=excluded.recipient,wrapped=excluded.wrapped`, p.Env, p.Key, p.Hours, p.Keep, time.Now().Add(time.Duration(p.Hours)*time.Hour).Unix(), p.Recipient, p.Wrapped)
		return err
	})
}
func (s *Store) Due(now time.Time) ([][2]string, error) {
	rows, err := s.readDB.Query("SELECT environment,app FROM backup_schedules WHERE next<=? ORDER BY next", now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items [][2]string
	for rows.Next() {
		var pair [2]string
		if err = rows.Scan(&pair[0], &pair[1]); err != nil {
			return nil, err
		}
		items = append(items, pair)
	}
	return items, rows.Err()
}
func (s *Store) FinishSchedule(p Schedule, now time.Time, outcome string) error {
	return s.change("scheduler", "database.schedule."+outcome, p.Env+"/"+p.Key, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE backup_schedules SET outcome=?,next=? WHERE environment=? AND app=?", outcome, now.Add(time.Duration(p.Hours)*time.Hour).Unix(), p.Env, p.Key)
		return err
	})
}
func (s *Store) ForgetScheduled(env, key, id string) error {
	return s.change("scheduler", "database.prune", env+"/"+key+"/"+id, func(tx *sql.Tx) error {
		_, err := tx.Exec("DELETE FROM snapshots WHERE environment=? AND app=? AND id=? AND scheduled=1", env, key, id)
		return err
	})
}
