package state

import (
	"database/sql"
	"encoding/json"
)

type LogPolicy struct {
	SizeMiB  int  `json:"sizeMiB"`
	Retain   int  `json:"retain"`
	Compress bool `json:"compress"`
}

const MaxLogArchives = 50

func (p LogPolicy) Valid() bool {
	return p.SizeMiB >= 1 && p.SizeMiB <= 1024 && p.Retain >= 1 && p.Retain <= MaxLogArchives
}

func (c Config) LogPolicy() LogPolicy {
	if c.Logging == nil {
		return LogPolicy{SizeMiB: 50, Retain: 5, Compress: true}
	}
	return *c.Logging
}

func (s *Store) SetLogging(actor, env, key string, p LogPolicy) error {
	if !p.Valid() {
		return ErrInvalid
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.change(actor, "process.logging", env+"/"+key, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE applications SET desired=json_set(desired,'$.logging',json(?)) WHERE environment=? AND key=? AND json_extract(desired,'$.kind')='process'", string(data), env, key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
