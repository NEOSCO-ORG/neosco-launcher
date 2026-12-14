package state

import (
	"database/sql"
	"errors"
)

type Source struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Revision int    `json:"-"`
}

var ErrStale = errors.New("stale or conflicting index")

func (s *Store) Sources(env string) ([]Source, error) {
	rows, err := s.db.Query("SELECT name,url,revision FROM sources WHERE environment=? ORDER BY name", env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Source{}
	for rows.Next() {
		var source Source
		if err = rows.Scan(&source.Name, &source.URL, &source.Revision); err != nil {
			return nil, err
		}
		result = append(result, source)
	}
	return result, rows.Err()
}
func (s *Store) SetSource(actor, env, name, base, token string) error {
	if token == "" {
		return ErrInvalid
	}
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "source.configure", env+"/"+name, func(tx *sql.Tx) error {
		result, err := tx.Exec("INSERT INTO sources(environment,name,url) VALUES(?,?,?) ON CONFLICT(environment,name) DO UPDATE SET revision=revision+1 WHERE url=excluded.url", env, name, base)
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
	tx, err := s.db.Begin()
	if err != nil {
		return Source{}, "", err
	}
	defer tx.Rollback()
	var src Source
	if err = tx.QueryRow("SELECT name,url,revision FROM sources WHERE environment=? AND name=?", env, name).Scan(&src.Name, &src.URL, &src.Revision); err != nil {
		return Source{}, "", ErrMissing
	}
	token, err := s.vault.get(tx, ref{"source", env, name})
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
