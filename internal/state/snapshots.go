package state

import (
	"database/sql"
	"time"
)

type Snapshot struct {
	ID        string    `json:"id"`
	Actor     string    `json:"actor"`
	Created   time.Time `json:"created"`
	Size      int64     `json:"size"`
	Digest    string    `json:"digest"`
	Encrypted bool      `json:"encrypted"`
}

func (s *Store) Snapshots(env, key string) ([]Snapshot, error) {
	rows, err := s.db.Query("SELECT id,actor,created,size,digest,encrypted FROM snapshots WHERE environment=? AND app=? ORDER BY created DESC", env, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Snapshot{}
	for rows.Next() {
		var item Snapshot
		var date string
		if err = rows.Scan(&item.ID, &item.Actor, &date, &item.Size, &item.Digest, &item.Encrypted); err != nil {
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
		_, err := tx.Exec("INSERT INTO snapshots(id,environment,app,actor,created,size,digest,encrypted) VALUES(?,?,?,?,?,?,?,?)", item.ID, env, key, actor, item.Created.UTC().Format(time.RFC3339Nano), item.Size, item.Digest, item.Encrypted)
		return err
	})
}
