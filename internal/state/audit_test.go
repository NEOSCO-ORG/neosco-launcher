package state

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

func seedExpiredAudit(tb testing.TB, s *Store, now time.Time, count int) {
	tb.Helper()
	tx, err := s.db.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	base := now.AddDate(0, 0, -20)
	for i := range count {
		if _, err = tx.Exec("INSERT INTO audit(occurred_at,actor,action,target) VALUES(?,?,?,?)", base.Add(time.Duration(i)*time.Second).Format(time.DateTime), "owner", "old.backlog", "lab"); err != nil {
			tx.Rollback()
			tb.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		tb.Fatal(err)
	}
}

func percentileDuration(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func BenchmarkConcurrentReadsDuringPruneAudit(b *testing.B) {
	now := time.Now().UTC().Truncate(time.Second)
	var allPortLatencies []time.Duration
	var allCheckLatencies []time.Duration
	var totalPortOps, totalCheckOps atomic.Int64
	var totalElapsed time.Duration

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s, err := Open(filepath.Join(b.TempDir(), "data"), "")
		if err != nil {
			b.Fatal(err)
		}
		if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 10, Mode: "archive"}); err != nil {
			s.Close()
			b.Fatal(err)
		}
		seedExpiredAudit(b, s, now, 5000)

		var done atomic.Bool
		var wg sync.WaitGroup
		var portMu, checkMu sync.Mutex

		b.StartTimer()
		start := time.Now()

		// Concurrent Port() readers
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var local []time.Duration
				for !done.Load() {
					t0 := time.Now()
					if _, err := s.Port(); err != nil {
						b.Errorf("Port failed: %v", err)
						return
					}
					local = append(local, time.Since(t0))
					totalPortOps.Add(1)
				}
				portMu.Lock()
				allPortLatencies = append(allPortLatencies, local...)
				portMu.Unlock()
			}()
		}

		// Concurrent CheckStorage() reader
		wg.Add(1)
		go func() {
			defer wg.Done()
			var local []time.Duration
			for !done.Load() {
				t0 := time.Now()
				if !s.CheckStorage(context.Background()) {
					b.Errorf("CheckStorage returned false")
					return
				}
				local = append(local, time.Since(t0))
				totalCheckOps.Add(1)
			}
			checkMu.Lock()
			allCheckLatencies = append(allCheckLatencies, local...)
			checkMu.Unlock()
		}()

		n, err := s.PruneAudit(now)
		done.Store(true)
		wg.Wait()
		totalElapsed += time.Since(start)
		b.StopTimer()

		if err != nil || n != 5000 {
			s.Close()
			b.Fatalf("PruneAudit = (%d, %v), want (5000, nil)", n, err)
		}
		s.Close()
	}

	if secs := totalElapsed.Seconds(); secs > 0 {
		b.ReportMetric(float64(percentileDuration(allPortLatencies, 0.95).Microseconds())/1000.0, "p95-port-ms")
		b.ReportMetric(float64(percentileDuration(allCheckLatencies, 0.95).Microseconds())/1000.0, "p95-check-ms")
		b.ReportMetric(float64(totalPortOps.Load())/secs, "port-ops/s")
		b.ReportMetric(float64(totalCheckOps.Load())/secs, "check-ops/s")
	}
}

func TestReadPoolEnforcesQueryOnly(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.readDB.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','should.fail','lab')"); err == nil {
		t.Fatal("read-only pool permitted write")
	}
	var queryOnly int
	if err := s.readDB.QueryRow("PRAGMA query_only").Scan(&queryOnly); err != nil || queryOnly != 1 {
		t.Fatalf("PRAGMA query_only = (%d, %v), want (1, nil)", queryOnly, err)
	}
	var busyTimeout int
	if err := s.readDB.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout != 5000 {
		t.Fatalf("PRAGMA busy_timeout = (%d, %v), want (5000, nil)", busyTimeout, err)
	}
}

func TestPruneAuditConcurrentPolicyChangeToKeep(t *testing.T) {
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
	second := addAuditAt(t, s, now.AddDate(0, 0, -35), "second.old", "lab")

	hookCalled := false
	s.onArchive = func() {
		hookCalled = true
		if err := s.SetAuditPolicy("owner", AuditPolicy{Days: 30, Mode: "keep"}); err != nil {
			t.Errorf("SetAuditPolicy during Phase 2 failed: %v", err)
		}
	}

	n, err := s.PruneAudit(now)
	if err != nil || n != 0 {
		t.Fatalf("PruneAudit = (%d, %v), want (0, nil)", n, err)
	}
	if !hookCalled {
		t.Fatal("expected Phase 2 archive hook to run")
	}

	var remaining int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE id IN (?,?)", first, second).Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("expired rows deleted despite policy change: count=%d err=%v", remaining, err)
	}
	var pruneRecords int
	if err = s.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action='audit.prune'").Scan(&pruneRecords); err != nil || pruneRecords != 0 {
		t.Fatalf("unexpected audit.prune record: count=%d err=%v", pruneRecords, err)
	}
	policy, err := s.AuditPolicy()
	if err != nil || policy != (AuditPolicy{Days: 30, Mode: "keep"}) {
		t.Fatalf("unexpected policy after concurrent change: %#v %v", policy, err)
	}
}

func TestPruneAuditConcurrentReadsAndDetachedArchival(t *testing.T) {
	t.Run("reads bypass active writer lock", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err = s.Claim(Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
			t.Fatal(err)
		}

		// Hold the single writer connection open in a write transaction.
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','tx.hold','lab')"); err != nil {
			t.Fatal(err)
		}

		// Concurrent reads must complete immediately on s.readDB without waiting for tx.
		done := make(chan error, 1)
		go func() {
			if port, err := s.Port(); err != nil || port != FirstPort {
				done <- fmt.Errorf("Port = (%d, %v)", port, err)
				return
			}
			if allowed, err := s.AdminAllows(netip.MustParseAddr("127.0.0.1")); err != nil || !allowed {
				done <- fmt.Errorf("AdminAllows = (%v, %v)", allowed, err)
				return
			}
			if _, u, err := s.Lookup("owner"); err != nil || u.Username != "owner" {
				done <- fmt.Errorf("Lookup = (%#v, %v)", u, err)
				return
			}
			if !s.CheckStorage(context.Background()) {
				done <- errors.New("CheckStorage returned false")
				return
			}
			done <- nil
		}()

		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reads blocked behind active s.db write transaction")
		}
	})

	t.Run("archival phase holds no sqlite write transaction", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 10, Mode: "archive"}); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		addAuditAt(t, s, now.AddDate(0, 0, -20), "old.event", "lab")

		inArchive := make(chan struct{})
		releaseArchive := make(chan struct{})
		s.onArchive = func() {
			close(inArchive)
			<-releaseArchive
		}

		pruneDone := make(chan error, 1)
		go func() {
			n, err := s.PruneAudit(now)
			if err != nil {
				pruneDone <- err
				return
			}
			if n != 1 {
				pruneDone <- fmt.Errorf("PruneAudit = %d, want 1", n)
				return
			}
			pruneDone <- nil
		}()

		select {
		case <-inArchive:
		case <-time.After(2 * time.Second):
			t.Fatal("PruneAudit did not reach Phase 2 archival")
		}

		// While PruneAudit is paused in Phase 2 archival, both a write on s.db
		// and reads on s.readDB must succeed immediately without blocking.
		opsDone := make(chan error, 1)
		go func() {
			if err := s.Record("owner", "concurrent.write", "lab"); err != nil {
				opsDone <- fmt.Errorf("Record during archival failed: %w", err)
				return
			}
			if _, err := s.Port(); err != nil {
				opsDone <- fmt.Errorf("Port during archival failed: %w", err)
				return
			}
			if allowed, err := s.AdminAllows(netip.MustParseAddr("127.0.0.1")); err != nil || !allowed {
				opsDone <- fmt.Errorf("AdminAllows during archival = (%v, %v)", allowed, err)
				return
			}
			opsDone <- nil
		}()

		select {
		case err := <-opsDone:
			close(releaseArchive)
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			close(releaseArchive)
			t.Fatal("concurrent write or reads blocked during Phase 2 archival")
		}

		if err := <-pruneDone; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("backlog archival with concurrent reads and storage checks", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "data"), "")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 10, Mode: "archive"}); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		seedExpiredAudit(t, s, now, 5000)

		var done atomic.Bool
		var wg sync.WaitGroup
		var portReads atomic.Int64
		var allowReads atomic.Int64
		var errMu sync.Mutex
		var readErr error
		recordErr := func(err error) {
			errMu.Lock()
			if readErr == nil {
				readErr = err
			}
			errMu.Unlock()
		}

		wg.Add(3)
		go func() {
			defer wg.Done()
			for !done.Load() {
				if _, err := s.Port(); err != nil {
					recordErr(fmt.Errorf("Port: %w", err))
					return
				}
				portReads.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			addr := netip.MustParseAddr("127.0.0.1")
			for !done.Load() {
				if ok, err := s.AdminAllows(addr); err != nil || !ok {
					recordErr(fmt.Errorf("AdminAllows: (%v, %w)", ok, err))
					return
				}
				allowReads.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			for !done.Load() {
				if !s.CheckStorage(context.Background()) {
					recordErr(errors.New("CheckStorage returned false"))
					return
				}
			}
		}()

		n, err := s.PruneAudit(now)
		done.Store(true)
		wg.Wait()

		if err != nil || n != 5000 {
			t.Fatalf("PruneAudit = (%d, %v), want (5000, nil)", n, err)
		}
		if readErr != nil {
			t.Fatal(readErr)
		}
		if portReads.Load() == 0 || allowReads.Load() == 0 {
			t.Fatalf("expected concurrent reads during archival, got port=%d allow=%d", portReads.Load(), allowReads.Load())
		}
	})
}

func TestPruneAuditSerializesConcurrentCallers(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.SetAuditPolicy("owner", AuditPolicy{Days: 10, Mode: "archive"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seedExpiredAudit(t, s, now, 1500)

	var wg sync.WaitGroup
	counts := make([]int, 2)
	errs := make([]error, 2)
	start := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			counts[idx], errs[idx] = s.PruneAudit(now)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d error: %v", i, err)
		}
	}
	if total := counts[0] + counts[1]; total != 1500 {
		t.Fatalf("total pruned = %d (%v), want 1500", total, counts)
	}

	dir := filepath.Join(s.DataDir(), "audit-archives")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 archive files, got %d (%v)", len(entries), err)
	}
	lines := 0
	for _, entry := range entries {
		f, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			lines++
		}
		f.Close()
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
	}
	if lines != 1500 {
		t.Fatalf("archived lines = %d, want 1500 (duplicate archival detected)", lines)
	}
}
