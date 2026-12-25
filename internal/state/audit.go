package state

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type AuditPolicy struct {
	Days int    `json:"days"`
	Mode string `json:"mode"`
}

func (p AuditPolicy) Valid() bool {
	return p.Days >= 1 && p.Days <= 3650 && (p.Mode == "keep" || p.Mode == "archive" || p.Mode == "prune")
}

func (s *Store) AuditPolicy() (AuditPolicy, error) {
	var p AuditPolicy
	err := s.readDB.QueryRow("SELECT audit_days,audit_mode FROM settings WHERE id=1").Scan(&p.Days, &p.Mode)
	return p, err
}

func (s *Store) SetAuditPolicy(actor string, p AuditPolicy) error {
	if !p.Valid() {
		return ErrInvalid
	}
	return s.change(actor, "audit.retention", fmt.Sprintf("%s/%d", p.Mode, p.Days), func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE settings SET audit_days=?,audit_mode=? WHERE id=1", p.Days, p.Mode)
		return err
	})
}

type archiveRow struct {
	ID int64 `json:"id"`
	Event
}

// PruneAudit processes expired events in bounded batches until the backlog is
// cleared. Concurrent calls are serialized so the same batch is not archived
// twice.
func (s *Store) PruneAudit(now time.Time) (int, error) {
	s.pruneMu.Lock()
	defer s.pruneMu.Unlock()
	total := 0
	for {
		n, err := s.pruneAuditBatch(now)
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, nil
		}
		total += n
	}
}

// A failure before commit leaves the original events available, even if a
// complete archive already exists.
func (s *Store) pruneAuditBatch(now time.Time) (int, error) {
	// Phase 1: Read policy and up to 1,000 expired rows from the read-only pool
	// without holding a write transaction.
	p, err := s.AuditPolicy()
	if err != nil {
		return 0, err
	}
	if !p.Valid() {
		return 0, ErrInvalid
	}
	if p.Mode == "keep" {
		return 0, nil
	}
	cutoff := now.UTC().AddDate(0, 0, -p.Days).Format(time.DateTime)
	rows, err := s.readDB.Query("SELECT id,occurred_at,actor,action,target,outcome,source FROM audit WHERE occurred_at<? ORDER BY occurred_at,id LIMIT 1000", cutoff)
	if err != nil {
		return 0, err
	}
	var events []archiveRow
	for rows.Next() {
		var row archiveRow
		if err = rows.Scan(&row.ID, &row.Time, &row.Actor, &row.Action, &row.Target, &row.Outcome, &row.Source); err != nil {
			rows.Close()
			return 0, err
		}
		if _, err = time.Parse(time.DateTime, row.Time); err != nil {
			rows.Close()
			return 0, err
		}
		events = append(events, row)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}

	// Phase 2: Archive JSONL files and sync to disk outside any SQLite transaction.
	destination := "no-archive"
	if p.Mode == "archive" {
		if s.onArchive != nil {
			s.onArchive()
		}
		destination, err = s.archiveAudit(events, now)
		if err != nil {
			return 0, err
		}
	}

	// Phase 3: Open a short write transaction on s.db, verify the retention policy
	// has not changed, record audit.prune, and delete the archived batch.
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var current AuditPolicy
	if err = tx.QueryRow("SELECT audit_days,audit_mode FROM settings WHERE id=1").Scan(&current.Days, &current.Mode); err != nil {
		return 0, err
	}
	if !current.Valid() {
		return 0, ErrInvalid
	}
	if current != p {
		return 0, nil
	}
	target := fmt.Sprintf("%s/%d/%d-days", destination, len(events), p.Days)
	if _, err = tx.Exec("INSERT INTO audit(occurred_at,actor,action,target) VALUES(?,?,?,?)", now.UTC().Format(time.DateTime), "scheduler", "audit.prune", target); err != nil {
		return 0, err
	}
	last := events[len(events)-1]
	res, err := tx.Exec("DELETE FROM audit WHERE occurred_at<? AND (occurred_at,id)<=(?,?)", cutoff, last.Time, last.ID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(events)) {
		if err != nil {
			return 0, err
		}
		return 0, ErrStale
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return len(events), nil
}

func (s *Store) archiveAudit(events []archiveRow, now time.Time) (string, error) {
	dir := filepath.Join(s.DataDir(), "audit-archives")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", ErrInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	name := "audit-" + now.UTC().Format("20060102T150405Z") + "-" + rand.Text() + ".jsonl"
	tmp := name + ".tmp"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer root.Remove(tmp)
	enc := json.NewEncoder(f)
	for _, event := range events {
		if err = enc.Encode(event); err != nil {
			f.Close()
			return "", err
		}
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return "", err
	}
	if err = root.Rename(tmp, name); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		d, err := root.Open(".")
		if err != nil {
			return "", err
		}
		if err = errors.Join(d.Sync(), d.Close()); err != nil {
			return "", err
		}
	}
	return name, nil
}
