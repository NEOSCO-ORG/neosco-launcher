package state

import "database/sql"

// Save the running configuration, including its package identity, before
// stopping any app. Repeated stops preserve interrupted work.
func (s *Store) SetPaused(actor, env string, paused bool) error {
	action := "environment.start"
	if paused {
		action = "environment.stop"
	}
	return s.change(actor, action, env, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE environments SET paused=? WHERE key=?", paused, env)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrMissing
		}
		if paused {
			_, err = tx.Exec("UPDATE applications SET resume_config=active WHERE environment=? AND active IS NOT NULL AND stopping=0", env)
		} else {
			// A stop may have been interrupted before the first signal. A
			// surviving instance needs no queued start once the gate reopens.
			_, err = tx.Exec("UPDATE applications SET resume_config=NULL WHERE environment=? AND active IS NOT NULL", env)
		}
		return err
	})
}

func (s *Store) KeepStopped(actor, env, key string) error {
	return s.change(actor, "application.keep-stopped", env+"/"+key, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE applications SET resume_config=NULL WHERE environment=? AND key=? AND active IS NULL AND resume_config IS NOT NULL", env, key)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
