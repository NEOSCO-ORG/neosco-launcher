package state

import "database/sql"

func validLogLevel(level string) bool {
	return level == "debug" || level == "info" || level == "warn" || level == "error"
}

func (s *Store) LogLevel() (string, error) {
	var level string
	err := s.readDB.QueryRow("SELECT log_level FROM settings WHERE id=1").Scan(&level)
	return level, err
}

func (s *Store) SetLogLevel(actor, level string) error {
	if !validLogLevel(level) {
		return ErrInvalid
	}
	return s.change(actor, "logging.level", level, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE settings SET log_level=? WHERE id=1", level)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
