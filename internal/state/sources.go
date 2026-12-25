package state

import (
	"database/sql"
	"errors"
)

type Source struct {
	Repository string `json:"repository,omitempty"`
	Preferred  bool   `json:"preferred"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	Revision   int    `json:"-"`
}

var ErrStale = errors.New("stale or conflicting index")

func (s *Store) Sources(env string) ([]Source, error) {
	rows, err := s.readDB.Query("SELECT name,url,revision,repository,preferred FROM sources WHERE environment=? ORDER BY preferred DESC,name", env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Source{}
	for rows.Next() {
		var source Source
		if err = rows.Scan(&source.Name, &source.URL, &source.Revision, &source.Repository, &source.Preferred); err != nil {
			return nil, err
		}
		result = append(result, source)
	}
	return result, rows.Err()
}
func (s *Store) SetSource(actor, env, name, base, token string) error {
	return s.ConfigureSource(actor, env, Source{Name: name, URL: base}, token)
}

func (s *Store) ConfigureSource(actor, env string, src Source, token string) error {
	name := src.Name
	if token == "" {
		return ErrInvalid
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "source.configure", env+"/"+name, func(tx *sql.Tx) error {
		if src.Preferred {
			if _, err := tx.Exec("UPDATE sources SET preferred=0 WHERE environment=? AND preferred=1", env); err != nil {
				return err
			}
		}
		result, err := tx.Exec(`INSERT INTO sources(environment,name,url,repository,preferred)
 VALUES(?,?,?,?,NOT EXISTS(SELECT 1 FROM sources WHERE environment=? AND preferred=1))
 ON CONFLICT(environment,name) DO UPDATE SET revision=revision+1,preferred=max(preferred,excluded.preferred)
 WHERE url=excluded.url AND repository=excluded.repository`, env, name, src.URL, src.Repository, env)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrDuplicate
		}
		return s.vault.put(tx, ref{"source", env, name}, []byte(token))
	})
}
func (s *Store) SourceCredential(env, name string) (Source, string, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()
	tx, err := s.readDB.Begin()
	if err != nil {
		return Source{}, "", err
	}
	defer tx.Rollback()
	var src Source
	if err = tx.QueryRow("SELECT name,url,revision,repository,preferred FROM sources WHERE environment=? AND (name=? OR (?='' AND preferred=1))", env, name, name).Scan(&src.Name, &src.URL, &src.Revision, &src.Repository, &src.Preferred); err != nil {
		return Source{}, "", ErrMissing
	}
	token, err := s.vault.get(tx, ref{"source", env, src.Name})
	return src, string(token), err
}
func (s *Store) Remember(env string, src Source, repo, channel string, seq int64, hash string) error {
	result, err := s.db.Exec(`INSERT INTO freshness
 SELECT environment,name,?,?,?,? FROM sources WHERE environment=? AND name=? AND revision=?
 ON CONFLICT(environment,source,repository,channel) DO UPDATE SET sequence=excluded.sequence,digest=excluded.digest
 WHERE excluded.sequence>sequence OR (excluded.sequence=sequence AND excluded.digest=digest)`, repo, channel, seq, hash, env, src.Name, src.Revision)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrStale
	}
	return nil
}
