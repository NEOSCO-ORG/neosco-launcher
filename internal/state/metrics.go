package state

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"regexp"
)

var scrapeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

func (s *Store) SetScrapeToken(actor, token string) error {
	if token == "" {
		return s.change(actor, "metrics.disable", "launcher", func(tx *sql.Tx) error {
			_, err := tx.Exec("DELETE FROM scrape_access")
			return err
		})
	}
	if !scrapeToken.MatchString(token) {
		return ErrInvalid
	}
	digest := sha256.Sum256([]byte(token))
	return s.change(actor, "metrics.configure", "launcher", func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO scrape_access(id,digest) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET digest=excluded.digest", digest[:])
		return err
	})
}

func (s *Store) ScrapeEnabled() (bool, error) {
	var enabled bool
	err := s.readDB.QueryRow("SELECT EXISTS(SELECT 1 FROM scrape_access)").Scan(&enabled)
	return enabled, err
}
func (s *Store) AllowScrape(token string) bool {
	if !scrapeToken.MatchString(token) {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	var saved []byte
	return s.readDB.QueryRow("SELECT digest FROM scrape_access WHERE id=1").Scan(&saved) == nil && subtle.ConstantTimeCompare(saved, digest[:]) == 1
}
