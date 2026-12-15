package state

import (
	"database/sql"
	"encoding/json"
)

type Supervision struct {
	StartSeconds  int    `json:"startSeconds,omitempty"`
	DrainSeconds  int    `json:"drainSeconds,omitempty"`
	Startup       string `json:"startup,omitempty"`
	StopSignal    string `json:"stopSignal"`
	StopSeconds   int    `json:"stopSeconds"`
	MemoryMiB     int    `json:"memoryMiB"`
	MemorySeconds int    `json:"memorySeconds"`
	MemoryRestart bool   `json:"memoryRestart"`
	Crash         bool   `json:"crash"`
	Unhealthy     bool   `json:"unhealthy"`
	Failures      int    `json:"failures"`
	Backoff       int    `json:"backoff"`
	Limit         int    `json:"limit"`
}

func (p Supervision) StartupSeconds() int {
	if p.StartSeconds <= 0 {
		return 8
	}
	return p.StartSeconds
}

func (p Supervision) StartupMode() string {
	switch p.Startup {
	case "always", "manual":
		return p.Startup
	default:
		return "restore"
	}
}

func (p Supervision) Valid() bool {
	startupValid := p.Startup == "" || p.Startup == "restore" || p.Startup == "always" || p.Startup == "manual"
	memoryValid := p.MemoryMiB == 0 && p.MemorySeconds == 0 && !p.MemoryRestart ||
		p.MemoryMiB >= 1 && p.MemoryMiB <= 1048576 && p.MemorySeconds >= 10 && p.MemorySeconds <= 3600
	stopValid := (p.StopSignal == "" || p.StopSignal == "TERM" || p.StopSignal == "INT") && p.StopSeconds >= 0 && p.StopSeconds <= 120
	return p.StartSeconds >= 0 && p.StartSeconds <= 120 && p.DrainSeconds >= 0 && p.DrainSeconds <= 120 && startupValid && stopValid && memoryValid && p.Failures >= 2 && p.Failures <= 30 && p.Backoff >= 5 && p.Backoff <= 300 && p.Limit >= 1 && p.Limit <= 10
}

type Recovery struct {
	Attempts int   `json:"attempts"`
	Due      int64 `json:"due"`
	Blocked  bool  `json:"blocked"`
}

func (s *Store) SetSupervision(actor, env, key string, p Supervision) error {
	if !p.Valid() {
		return ErrInvalid
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.change(actor, "process.supervision", env+"/"+key, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE applications SET supervision=?,recovery='{}' WHERE environment=? AND key=? AND json_extract(desired,'$.kind')='process'", string(data), env, key)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}

// SaveRecovery charges the attempt before launch so an engine restart cannot
// reset the budget or erase a pending delay.
func (s *Store) SaveRecovery(a Application, action string) error {
	data, err := json.Marshal(a.Recovery)
	if err != nil {
		return err
	}
	return s.change("supervisor", "process."+action, a.Environment+"/"+a.Key, func(tx *sql.Tx) error {
		result, err := tx.Exec("UPDATE applications SET recovery=? WHERE environment=? AND key=? AND pid=? AND started=? AND active IS NOT NULL AND stopping=0 AND maintenance=0 AND applied_revision=secret_revision", string(data), a.Environment, a.Key, a.Process.PID, a.Process.Started)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return ErrStale
		}
		return nil
	})
}

func (a Application) MemoryIncident() Incident {
	return Incident{Environment: a.Environment, App: a.Key, Reason: "Sustained high process memory", Critical: true}
}
