package state

import "database/sql"

var telemetryRef = ref{"telemetry", "launcher", "otlp"}

func (s *Store) Telemetry() ([]byte, error) {
	s.vault.RLock()
	defer s.vault.RUnlock()
	tx, err := s.readDB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	data, err := s.vault.get(tx, telemetryRef)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return data, err
}

func (s *Store) SetTelemetry(actor string, data []byte) error {
	s.vault.RLock()
	defer s.vault.RUnlock()
	return s.change(actor, "telemetry.configure", "launcher", func(tx *sql.Tx) error {
		if len(data) == 0 {
			_, err := tx.Exec("DELETE FROM secrets WHERE scope='telemetry' AND owner='launcher' AND field='otlp'")
			return err
		}
		return s.vault.put(tx, telemetryRef, data)
	})
}
