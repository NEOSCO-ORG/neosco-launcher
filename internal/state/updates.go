package state

import (
	"database/sql"
	"fmt"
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
