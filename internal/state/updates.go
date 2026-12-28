package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type UpdateConfig struct {
	URL           string `json:"url"`
	IntervalHours int    `json:"intervalHours"`
}

func (s *Store) UpdateConfig() (UpdateConfig, error) {
	var c UpdateConfig
	err := s.readDB.QueryRow("SELECT update_url,update_interval_hours FROM settings WHERE id=1").Scan(&c.URL, &c.IntervalHours)
	return c, err
}

// ReadUpdateURL reads the saved update metadata URL in read-only mode without
// acquiring engine.lock, so desktop update checks work both online and offline.
func ReadUpdateURL(dataDir string) string {
	path := filepath.Join(dataDir, "state.db")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	dsn, err := readOnlyDSN(path)
	if err != nil {
		return ""
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return ""
	}
	defer db.Close()
	var raw string
	if err := db.QueryRow("SELECT update_url FROM settings WHERE id=1").Scan(&raw); err != nil {
		return ""
	}
	return strings.TrimSpace(raw)
}

func (s *Store) SetUpdateSettings(actor, rawURL string, interval int) error {
	if interval < 0 || interval > 720 || len(rawURL) > 2048 || strings.ContainsAny(rawURL, "\r\n\x00") {
		return ErrInvalid
	}
	return s.change(actor, "update.configure", fmt.Sprintf("interval-%dh", interval), func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE settings SET update_url=?,update_interval_hours=? WHERE id=1", rawURL, interval)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
