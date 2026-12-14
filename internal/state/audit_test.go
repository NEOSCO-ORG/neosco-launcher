package state

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func addAuditAt(t *testing.T, s *Store, at time.Time, action, target string) int64 {
	t.Helper()
	res, err := s.db.Exec("INSERT INTO audit(occurred_at,actor,action,target) VALUES(?,?,?,?)", at.UTC().Format(time.DateTime), "owner", action, target)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func auditActions(t *testing.T, s *Store) []Event {
	t.Helper()
	events, err := s.Audit()
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestAuditRetentionDefaultsAndValidation(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	policy, err := s.AuditPolicy()
	if err != nil || policy != (AuditPolicy{Days: 90, Mode: "prune"}) {
		t.Fatal(policy, err)
	}
	for _, invalid := range []AuditPolicy{{0, "prune"}, {3651, "archive"}, {30, "delete"}, {30, ""}} {
		if err = s.SetAuditPolicy("owner", invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted %#v: %v", invalid, err)
		}
	}
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 30, Mode: "keep"}); err != nil {
		t.Fatal(err)
	}
	policy, err = s.AuditPolicy()
	if err != nil || policy != (AuditPolicy{Days: 30, Mode: "keep"}) {
		t.Fatal(policy, err)
	}
	events := auditActions(t, s)
	if len(events) != 1 || events[0].Action != "audit.retention" || events[0].Actor != "owner" || events[0].Target != "keep/30" {
		t.Fatal(events)
	}
}

func TestSchema31UpgradesWithoutDestructiveAuditTrigger(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 31; i++ {
		ddl, err := migrations.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(ddl)); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().UTC().AddDate(-1, 0, 0).Format(time.DateTime)
	if _, err = db.Exec(fmt.Sprintf("INSERT INTO settings(id,admin_port) VALUES(1,20000); PRAGMA application_id=%d; PRAGMA user_version=31; INSERT INTO audit(actor,action,target) VALUES('owner','old.action','lab'); UPDATE audit SET occurred_at=?", applicationID), old); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var triggers int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='bound_audit'").Scan(&triggers); err != nil || triggers != 0 {
		t.Fatal("destructive trigger survived", triggers, err)
	}
	var index int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='audit_retention'").Scan(&index); err != nil || index != 1 {
		t.Fatal("retention index missing", index, err)
	}
	policy, err := s.AuditPolicy()
	if err != nil || policy != (AuditPolicy{Days: 90, Mode: "prune"}) {
		t.Fatal(policy, err)
	}
	events := auditActions(t, s)
	if len(events) != 1 || events[0].Action != "old.action" || events[0].Outcome != OutcomeSuccess {
		t.Fatal("old audit event lost before explicit prune", events)
	}
	addAuditAt(t, s, time.Now().UTC().AddDate(-1, 0, 0), "new.old.action", "lab")
	events = auditActions(t, s)
	if len(events) != 2 {
		t.Fatal("expired insert was silently deleted", events)
	}
}

func TestPruneAuditKeepsRecentAndBoundaryEvents(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 90, Mode: "prune"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	old := addAuditAt(t, s, now.AddDate(0, 0, -91), "old.action", "lab")
	addAuditAt(t, s, now.AddDate(0, 0, -90), "boundary.action", "lab")
	addAuditAt(t, s, now.AddDate(0, 0, -1), "recent.action", "lab")
	n, err := s.PruneAudit(now)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var oldCount int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE id=?", old).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatal("old event remained", oldCount, err)
	}
	events := auditActions(t, s)
	seen := map[string]Event{}
	for _, event := range events {
		seen[event.Action] = event
	}
	if _, ok := seen["boundary.action"]; !ok {
		t.Fatal("boundary event removed")
	}
	if _, ok := seen["recent.action"]; !ok {
		t.Fatal("recent event removed")
	}
	prune, ok := seen["audit.prune"]
	if !ok || prune.Actor != "scheduler" || prune.Target != "no-archive/1/90-days" || prune.Time != now.Format(time.DateTime) {
		t.Fatal("missing prune record", prune)
	}
	if _, err = os.Stat(filepath.Join(s.DataDir(), "audit-archives")); !os.IsNotExist(err) {
		t.Fatal("prune without archive created archive directory")
	}
	if n, err = s.PruneAudit(now); err != nil || n != 0 {
		t.Fatal("second prune changed state", n, err)
	}
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 1, Mode: "keep"}); err != nil {
		t.Fatal(err)
	}
	addAuditAt(t, s, now.AddDate(0, 0, -100), "kept.action", "lab")
	if n, err = s.PruneAudit(now); err != nil || n != 0 {
		t.Fatal("keep mode pruned", n, err)
	}
	events = auditActions(t, s)
	found := false
	for _, event := range events {
		if event.Action == "kept.action" {
			found = true
		}
	}
	if !found {
		t.Fatal("keep mode removed expired event")
	}
}

func TestPruneAuditArchivesBeforeRemoval(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 30, Mode: "archive"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	first := addAuditAt(t, s, now.AddDate(0, 0, -40), "first.old", "lab")
	second := addAuditAt(t, s, now.AddDate(0, 0, -31), "second.old", "lab")
	addAuditAt(t, s, now.AddDate(0, 0, -29), "recent", "lab")
	n, err := s.PruneAudit(now)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	dir := filepath.Join(s.DataDir(), "audit-archives")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("archive directory permissions", info, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("archive files", entries, err)
	}
	file := filepath.Join(dir, entries[0].Name())
	if storage := filepath.Ext(entries[0].Name()); storage != ".jsonl" {
		t.Fatal("unexpected archive name", entries[0].Name())
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("archive file permissions", info, err)
		}
	}
	events := auditActions(t, s)
	found := false
	for _, event := range events {
		if event.Action == "audit.prune" && event.Target == entries[0].Name()+"/2/30-days" {
			found = true
		}
	}
	if !found {
		t.Fatal("audit prune record does not name archive", events)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var archived []archiveRow
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var row archiveRow
		if err = json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		archived = append(archived, row)
	}
	if err = scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(archived) != 2 || archived[0].ID != first || archived[1].ID != second || archived[0].Action != "first.old" || archived[1].Action != "second.old" || archived[0].Actor != "owner" || archived[0].Target != "lab" {
		t.Fatal("archive content", archived)
	}
	var oldCount int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE id IN (?,?)", first, second).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatal("archived rows remained", oldCount, err)
	}
}

func TestPruneAuditClearsBacklogInBoundedBatches(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 10, Mode: "archive"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1002 {
		if _, err = tx.Exec("INSERT INTO audit(occurred_at,actor,action,target) VALUES(?,?,?,?)", now.AddDate(0, 0, -20).Add(time.Duration(i)*time.Second).Format(time.DateTime), "owner", "old.batch", "lab"); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	addAuditAt(t, s, now.AddDate(0, 0, -1), "recent", "lab")
	n, err := s.PruneAudit(now)
	if err != nil || n != 1002 {
		t.Fatal(n, err)
	}
	entries, err := os.ReadDir(filepath.Join(s.DataDir(), "audit-archives"))
	if err != nil || len(entries) != 2 {
		t.Fatal("expected two bounded archive batches", len(entries), err)
	}
	var remaining int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE actor='owner' AND action='old.batch'").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("backlog remained", remaining, err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatal("temporary archive file left behind", entry.Name())
		}
	}
}

func TestPruneAuditArchiveFailureLeavesEvents(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 1, Mode: "archive"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	id := addAuditAt(t, s, now.AddDate(0, 0, -2), "old.action", "lab")
	blocking := filepath.Join(s.DataDir(), "audit-archives")
	if err = os.WriteFile(blocking, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneAudit(now); err == nil || n != 0 {
		t.Fatal("archive failure reported success", n, err)
	}
	var count int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE id=? OR action='audit.prune'", id).Scan(&count); err != nil || count != 1 {
		t.Fatal("failed archive changed audit state", count, err)
	}
	if runtime.GOOS != "windows" {
		if err = os.Remove(blocking); err != nil {
			t.Fatal(err)
		}
		if err = os.Mkdir(blocking, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(blocking, 0755); err != nil {
			t.Fatal(err)
		}
		if n, err := s.PruneAudit(now); !errors.Is(err, ErrInvalid) || n != 0 {
			t.Fatal("insecure archive directory accepted", n, err)
		}
	}
}

func TestRecoveryDisablesAutomaticAuditRemoval(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "live")
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Claim(Account{"owner", []byte{1}, []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 5, Mode: "archive"}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "recovery.age")
	pass := strings.Repeat("x", 20)
	if err = s.Backup(file, pass); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(root, "restored")
	if err = Restore(restored, file, pass); err != nil {
		t.Fatal(err)
	}
	recovered, err := Open(restored, "")
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	policy, err := recovered.AuditPolicy()
	if err != nil || policy.Mode != "keep" || policy.Days != 5 {
		t.Fatal("restored retention policy", policy, err)
	}
}

func TestAuditOutcomes(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Record("owner", "ok.action", "lab"); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordOutcome("owner", "bad.action", "lab", OutcomeFailure); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordOutcome("owner", "invalid.action", "lab", "unknown"); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted invalid outcome", err)
	}
	events, err := s.Audit()
	if err != nil || len(events) != 2 || events[0].Action != "bad.action" || events[0].Outcome != OutcomeFailure || events[1].Action != "ok.action" || events[1].Outcome != OutcomeSuccess {
		t.Fatal("audit outcomes", events, err)
	}
}
