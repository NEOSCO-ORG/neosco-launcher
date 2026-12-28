package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"
)

func openAlertTestStore(t testing.TB) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	creds := Account{Username: "owner", Salt: make([]byte, 16), Hash: make([]byte, 32)}
	if err = s.Claim(creds); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNextDeliveriesExclusionAndFIFO(t *testing.T) {
	s := openAlertTestStore(t)
	for _, name := range []string{"alpha", "beta", "gamma"} {
		if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: name, Kind: "slack"}, []byte(`{"url":"https://`+name+`.example.test/hook"}`)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Second)
	// Enqueue two events for every target (opened then recovered).
	if err := s.Report(Incident{Reason: "Low disk space", Critical: true}, true, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(Incident{Reason: "Low disk space", Critical: true}, false, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	// limit <= 0 returns nil, nil.
	none, err := s.NextDeliveries(now, nil, 0)
	if err != nil || len(none) != 0 {
		t.Fatalf("expected empty slice for limit=0, got %v, %v", none, err)
	}

	// Excluding alpha with limit 2 returns beta and gamma heads only.
	batch, err := s.NextDeliveries(now, []string{"alpha"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 2 {
		t.Fatalf("expected 2 deliveries, got %d", len(batch))
	}
	if batch[0].Name != "beta" || batch[0].Event != "opened" || batch[1].Name != "gamma" || batch[1].Event != "opened" {
		t.Fatalf("unexpected batch: %+v", batch)
	}
	if string(batch[0].Secret) != `{"url":"https://beta.example.test/hook"}` {
		t.Fatalf("unexpected secret for beta: %s", batch[0].Secret)
	}

	// Failing beta's head delivery sets status=failed, backs off 1 minute,
	// and blocks beta's recovered event until 3 failures delete the head.
	if err = s.FinishDelivery(batch[0], false, now); err != nil {
		t.Fatal(err)
	}
	targets, err := s.AlertTargets()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if target.Name == "beta" && target.Status != "failed" {
			t.Fatalf("expected beta status failed, got %q", target.Status)
		}
	}

	// Beta should not appear before backoff expires (neither opened nor recovered).
	afterFail, err := s.NextDeliveries(now.Add(59*time.Second), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range afterFail {
		if d.Name == "beta" {
			t.Fatalf("beta delivery returned during backoff: %+v", d)
		}
	}

	// Exhaust remaining 2 attempts for beta's opened delivery.
	t1 := now.Add(time.Minute)
	retry1, err := s.NextDeliveries(t1, []string{"alpha", "gamma"}, 10)
	if err != nil || len(retry1) != 1 || retry1[0].ID != batch[0].ID {
		t.Fatalf("expected beta retry 1, got %+v, %v", retry1, err)
	}
	if err = s.FinishDelivery(retry1[0], false, t1); err != nil {
		t.Fatal(err)
	}

	t2 := t1.Add(time.Minute)
	retry2, err := s.NextDeliveries(t2, []string{"alpha", "gamma"}, 10)
	if err != nil || len(retry2) != 1 || retry2[0].ID != batch[0].ID {
		t.Fatalf("expected beta retry 2, got %+v, %v", retry2, err)
	}
	if err = s.FinishDelivery(retry2[0], false, t2); err != nil {
		t.Fatal(err)
	}

	// After 3 failed attempts, beta's opened delivery is deleted and recovered becomes head.
	nextBeta, err := s.NextDeliveries(t2, []string{"alpha", "gamma"}, 10)
	if err != nil || len(nextBeta) != 1 || nextBeta[0].Name != "beta" || nextBeta[0].Event != "recovered" {
		t.Fatalf("expected beta recovered after 3 failures, got %+v, %v", nextBeta, err)
	}

	// Replacing gamma while its head delivery is in flight prevents stale FinishDelivery status updates.
	if err = s.ConfigureAlert("owner", "replace", AlertTarget{Name: "gamma", Kind: "slack"}, []byte(`{"url":"https://gamma-new.example.test/hook"}`)); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishDelivery(batch[1], false, t2); err != nil {
		t.Fatal(err)
	}
	targets, err = s.AlertTargets()
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if target.Name == "gamma" && (target.Status != "" || target.Updated != 0) {
			t.Fatalf("replaced target received stale status update: %+v", target)
		}
	}

	// Confirm NextDelivery still works unchanged.
	d, err := s.NextDelivery(t2)
	if err != nil || d.Name != "alpha" {
		t.Fatalf("expected alpha from NextDelivery, got %+v, %v", d, err)
	}
	if err = s.FinishDelivery(d, true, t2); err != nil {
		t.Fatal(err)
	}
	d, err = s.NextDelivery(t2)
	if err != nil || d.Name != "alpha" || d.Event != "recovered" {
		t.Fatalf("expected alpha recovered from NextDelivery, got %+v, %v", d, err)
	}
	if err = s.FinishDelivery(d, true, t2); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishDelivery(nextBeta[0], true, t2); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextDelivery(t2); err != sql.ErrNoRows {
		t.Fatalf("expected sql.ErrNoRows when queue drained, got %v", err)
	}
}

func TestNextDeliveriesMissingSecret(t *testing.T) {
	s := openAlertTestStore(t)
	if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: "alpha", Kind: "slack"}, []byte(`{"url":"https://alpha.example.test/hook"}`)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	if err := s.Report(Incident{Reason: "Low disk space", Critical: true}, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DELETE FROM secrets WHERE scope='alert' AND owner='launcher' AND field='alpha'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NextDeliveries(now, nil, 8); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows from NextDeliveries when secret missing, got %v", err)
	}
	if _, err := s.NextDelivery(now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows from NextDelivery when secret missing, got %v", err)
	}
}

func explainPlan(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query("EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN failed for %q: %v", query, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func TestNextDeliveriesQueryPlan(t *testing.T) {
	s := openAlertTestStore(t)
	now := time.Now().Unix()

	for _, tc := range []struct {
		name  string
		db    *sql.DB
		query string
		args  []any
		want  string
	}{
		{
			name:  "NextDeliveries without exclude",
			db:    s.readDB,
			query: nextDeliveriesQuery(nil),
			args:  []any{now, 8},
			want:  "deliveries_target_id",
		},
		{
			name:  "NextDeliveries with exclude",
			db:    s.readDB,
			query: nextDeliveriesQuery([]string{"alpha"}),
			args:  []any{now, "alpha", 8},
			want:  "deliveries_target_id",
		},
		{
			name:  "Delete deliveries by target",
			db:    s.db,
			query: "DELETE FROM deliveries WHERE target=?",
			args:  []any{"alpha"},
			want:  "deliveries_target_id",
		},
		{
			name:  "Delete reminder deliveries by incident",
			db:    s.db,
			query: "DELETE FROM deliveries WHERE incident=? AND event='reminder'",
			args:  []any{1},
			want:  "deliveries_incident_event",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := explainPlan(t, tc.db, tc.query, tc.args...)
			if !strings.Contains(plan, tc.want) {
				t.Fatalf("expected query plan to use %s, got:\n%s", tc.want, plan)
			}
			for _, forbidden := range []string{"SCAN deliveries", "SCAN d ", "SCAN p "} {
				if strings.Contains(plan, forbidden) {
					t.Fatalf("unexpected full table scan (%q) in query plan:\n%s", forbidden, plan)
				}
			}
		})
	}
}

func TestNextDeliveriesConcurrentWithWriteTx(t *testing.T) {
	s := openAlertTestStore(t)
	secret := `{"url":"https://alpha.example.test/hook"}`
	if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: "alpha", Kind: "slack"}, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	if err := s.Report(Incident{Reason: "Low disk space", Critical: true}, true, now); err != nil {
		t.Fatal(err)
	}

	// Hold the single write connection in an active write transaction.
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','test','lock')"); err != nil {
		t.Fatal(err)
	}

	type result struct {
		list []Delivery
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		list, err := s.NextDeliveries(now, nil, 8)
		ch <- result{list: list, err: err}
	}()

	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("NextDeliveries failed while write tx held: %v", res.err)
		}
		if len(res.list) != 1 || res.list[0].Name != "alpha" || string(res.list[0].Secret) != secret {
			t.Fatalf("unexpected deliveries while write tx held: %+v", res.list)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("NextDeliveries blocked on active write transaction on s.db")
	}
}

func BenchmarkNextDeliveries(b *testing.B) {
	s := openAlertTestStore(b)
	targets := []string{"alpha", "beta"}
	for _, name := range targets {
		if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: name, Kind: "slack"}, []byte(`{"url":"https://`+name+`.example.test/hook"}`)); err != nil {
			b.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Second)
	backedOff := now.Add(time.Minute).Unix()

	tx, err := s.db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.Prepare("INSERT INTO deliveries(target,event,due) VALUES(?,?,?)")
	if err != nil {
		tx.Rollback()
		b.Fatal(err)
	}
	for i := 0; i < 10000; i++ {
		target := targets[i%len(targets)]
		due := int64(0)
		if i < len(targets) {
			due = backedOff
		}
		if _, err := stmt.Exec(target, "opened", due); err != nil {
			stmt.Close()
			tx.Rollback()
			b.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		tx.Rollback()
		b.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for b.Loop() {
		list, err := s.NextDeliveries(now, nil, 8)
		if err != nil {
			b.Fatal(err)
		}
		if len(list) != 0 {
			b.Fatalf("expected 0 due deliveries while both targets are backed off, got %d", len(list))
		}
	}
}

func TestReportAndRemindNoOpBypassWriteLock(t *testing.T) {
	s := openAlertTestStore(t)
	now := time.Now().Truncate(time.Second)

	runUnderWriteLock := func(t *testing.T, fn func() error) {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','tx.hold','alerts')"); err != nil {
			t.Fatal(err)
		}
		beforeWaits := s.db.Stats().WaitCount
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no-op call blocked behind active s.db write transaction")
		}
		if got := s.db.Stats().WaitCount - beforeWaits; got != 0 {
			t.Fatalf("expected 0 write-pool waits for no-op call, got %d", got)
		}
	}

	// Healthy Report and Remind with no open incidents bypass s.db.
	runUnderWriteLock(t, func() error {
		if err := s.Report(Incident{Environment: "prod", App: "api", Reason: "Application health check failed", Critical: true}, false, now); err != nil {
			return fmt.Errorf("healthy Report: %w", err)
		}
		if err := s.Remind(now); err != nil {
			return fmt.Errorf("empty Remind: %w", err)
		}
		return nil
	})

	// Open an incident so we can test already-open Report and not-yet-due Remind.
	inc := Incident{Environment: "prod", App: "api", Reason: "Application health check failed", Critical: true}
	if err := s.Report(inc, true, now); err != nil {
		t.Fatal(err)
	}

	runUnderWriteLock(t, func() error {
		if err := s.Report(inc, true, now.Add(time.Minute)); err != nil {
			return fmt.Errorf("already-open Report: %w", err)
		}
		if err := s.Remind(now.Add(30 * time.Minute)); err != nil {
			return fmt.Errorf("not-yet-due Remind: %w", err)
		}
		return nil
	})

	// Resolve that incident, then open two past-due incidents: one acknowledged and one silenced.
	if err := s.Report(inc, false, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	past := now.Add(-2 * time.Hour)
	ackInc := Incident{Environment: "prod", App: "worker", Reason: "Low disk space", Critical: true}
	muteInc := Incident{Environment: "prod", App: "web", Reason: "WAF detection burst"}
	if err := s.Report(ackInc, true, past); err != nil {
		t.Fatal(err)
	}
	if err := s.Report(muteInc, true, past); err != nil {
		t.Fatal(err)
	}
	owner := Identity{Username: "owner", Global: true}
	list, err := s.Incidents(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range list {
		if item.Resolved != 0 {
			continue
		}
		switch item.App {
		case "worker":
			if err := s.ActOnIncident(owner, item.Environment, item.ID, "acknowledge"); err != nil {
				t.Fatal(err)
			}
		case "web":
			if err := s.ActOnIncident(owner, item.Environment, item.ID, "silence"); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Remind must still bypass s.db when past-due open incidents are acknowledged or muted.
	runUnderWriteLock(t, func() error {
		if err := s.Remind(now); err != nil {
			return fmt.Errorf("acknowledged/muted Remind: %w", err)
		}
		return nil
	})
}

func TestReportAndRemindTransitionSemantics(t *testing.T) {
	s := openAlertTestStore(t)
	if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: "ops", Kind: "slack"}, []byte(`{"url":"https://ops.example.test/hook"}`)); err != nil {
		t.Fatal(err)
	}

	now := time.Now().Truncate(time.Second)
	inc := Incident{Environment: "prod", App: "api", Reason: "Low disk space", Critical: true}
	owner := Identity{Username: "owner", Global: true}

	drainEvents := func(t *testing.T, at time.Time) []string {
		t.Helper()
		var events []string
		for {
			d, err := s.NextDelivery(at)
			if err == sql.ErrNoRows {
				return events
			}
			if err != nil {
				t.Fatal(err)
			}
			events = append(events, d.Event)
			if err := s.FinishDelivery(d, true, at); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Open incident -> exactly one open incident and one opened delivery.
	if err := s.Report(inc, true, now); err != nil {
		t.Fatal(err)
	}
	// Duplicate failure -> no-op.
	if err := s.Report(inc, true, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := s.Incidents(owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Resolved != 0 || list[0].Opened != now.Unix() {
		t.Fatalf("unexpected incidents after open+dedup: %+v", list)
	}
	if got := drainEvents(t, now); len(got) != 1 || got[0] != "opened" {
		t.Fatalf("expected [opened], got %v", got)
	}

	// Remind before 1 hour -> no-op.
	if err := s.Remind(now.Add(59 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := drainEvents(t, now.Add(59*time.Minute)); len(got) != 0 {
		t.Fatalf("expected no reminder before due time, got %v", got)
	}

	// Remind at 1 hour -> enqueues reminder and advances reminder deadline by 1 hour.
	t1 := now.Add(time.Hour)
	if err := s.Remind(t1); err != nil {
		t.Fatal(err)
	}
	// Immediate second Remind -> no-op because reminder was advanced.
	if err := s.Remind(t1.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Leave the reminder delivery queued so we can verify resolution deletes pending reminders.
	var reminderCount int
	if err := s.readDB.QueryRow("SELECT COUNT(*) FROM deliveries WHERE event='reminder'").Scan(&reminderCount); err != nil {
		t.Fatal(err)
	}
	if reminderCount != 1 {
		t.Fatalf("expected 1 queued reminder delivery, got %d", reminderCount)
	}

	// Resolve incident -> sets resolved, clears pending reminder, enqueues recovered.
	t2 := t1.Add(2 * time.Minute)
	if err := s.Report(inc, false, t2); err != nil {
		t.Fatal(err)
	}
	// Repeated healthy report -> no-op.
	if err := s.Report(inc, false, t2.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err = s.Incidents(owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Resolved != t2.Unix() {
		t.Fatalf("expected resolved incident at %d, got %+v", t2.Unix(), list)
	}
	if got := drainEvents(t, t2); len(got) != 1 || got[0] != "recovered" {
		t.Fatalf("expected [recovered] with pending reminder removed, got %v", got)
	}

	// Concurrent callers racing to open and resolve the same incident must deduplicate cleanly.
	raceInc := Incident{Environment: "prod", App: "race", Reason: "Temporary traffic ban", Critical: true}
	const workers = 8
	runConcurrent := func(failed bool, at time.Time) {
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if err := s.Report(raceInc, failed, at); err != nil {
					errs <- err
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent Report(failed=%v) failed: %v", failed, err)
		}
	}

	t3 := t2.Add(time.Minute)
	runConcurrent(true, t3)
	if got := drainEvents(t, t3); len(got) != 1 || got[0] != "opened" {
		t.Fatalf("expected single [opened] from concurrent open race, got %v", got)
	}
	t4 := t3.Add(time.Minute)
	runConcurrent(false, t4)
	if got := drainEvents(t, t4); len(got) != 1 || got[0] != "recovered" {
		t.Fatalf("expected single [recovered] from concurrent resolve race, got %v", got)
	}
}

func seedIncidents(tb testing.TB, s *Store, resolvedCount, openCount int, oldestOpenCritical bool) {
	tb.Helper()
	now := time.Now().Truncate(time.Second).Unix()
	tx, err := s.db.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	stmt, err := tx.Prepare("INSERT INTO incidents(environment,app,reason,critical,opened,resolved,reminder) VALUES(?,?,?,?,?,?,?)")
	if err != nil {
		tx.Rollback()
		tb.Fatal(err)
	}
	for i := 0; i < resolvedCount; i++ {
		critical := 0
		if i%2 == 0 {
			critical = 1
		}
		if _, err := stmt.Exec("prod", fmt.Sprintf("resolved-%d", i), "Application health check failed", critical, now-1000, now-500, now); err != nil {
			stmt.Close()
			tx.Rollback()
			tb.Fatal(err)
		}
	}
	for i := 0; i < openCount; i++ {
		critical := 0
		if oldestOpenCritical && i == 0 {
			critical = 1
		}
		if _, err := stmt.Exec("prod", fmt.Sprintf("open-%04d", i), "Application health check failed", critical, now+int64(i), 0, now+3600); err != nil {
			stmt.Close()
			tx.Rollback()
			tb.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		tx.Rollback()
		tb.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
}

func TestOpenIncidentSummary(t *testing.T) {
	t.Run("zero open with resolved critical history", func(t *testing.T) {
		s := openAlertTestStore(t)
		seedIncidents(t, s, 10, 0, false)
		got, err := s.OpenIncidentSummary()
		if err != nil {
			t.Fatal(err)
		}
		if got.Open != 0 || got.Critical {
			t.Fatalf("expected {Open:0 Critical:false}, got %+v", got)
		}
	})

	t.Run("one open non-critical and critical", func(t *testing.T) {
		s := openAlertTestStore(t)
		now := time.Now().Truncate(time.Second)
		if err := s.Report(Incident{Environment: "prod", App: "web", Reason: "WAF detection burst", Critical: false}, true, now); err != nil {
			t.Fatal(err)
		}
		got, err := s.OpenIncidentSummary()
		if err != nil {
			t.Fatal(err)
		}
		if got.Open != 1 || got.Critical {
			t.Fatalf("expected {Open:1 Critical:false}, got %+v", got)
		}
		if err := s.Report(Incident{Environment: "prod", App: "api", Reason: "Application health check failed", Critical: true}, true, now); err != nil {
			t.Fatal(err)
		}
		got, err = s.OpenIncidentSummary()
		if err != nil {
			t.Fatal(err)
		}
		if got.Open != 2 || !got.Critical {
			t.Fatalf("expected {Open:2 Critical:true}, got %+v", got)
		}
	})

	t.Run("more than 200 open with only oldest critical", func(t *testing.T) {
		s := openAlertTestStore(t)
		seedIncidents(t, s, 50, 205, true)
		got, err := s.OpenIncidentSummary()
		if err != nil {
			t.Fatal(err)
		}
		if got.Open != 205 || !got.Critical {
			t.Fatalf("expected {Open:205 Critical:true}, got %+v", got)
		}
	})

	t.Run("uses readDB while write tx is held", func(t *testing.T) {
		s := openAlertTestStore(t)
		seedIncidents(t, s, 20, 3, true)

		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','test','lock')"); err != nil {
			t.Fatal(err)
		}

		type result struct {
			summary IncidentSummary
			err     error
		}
		ch := make(chan result, 1)
		go func() {
			summary, err := s.OpenIncidentSummary()
			ch <- result{summary: summary, err: err}
		}()
		select {
		case res := <-ch:
			if res.err != nil {
				t.Fatalf("OpenIncidentSummary failed while write tx held: %v", res.err)
			}
			if res.summary.Open != 3 || !res.summary.Critical {
				t.Fatalf("unexpected summary while write tx held: %+v", res.summary)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("OpenIncidentSummary blocked on active write transaction on s.db")
		}
	})
}

func TestOpenIncidentSummaryQueryPlan(t *testing.T) {
	s := openAlertTestStore(t)
	plan := explainPlan(t, s.readDB, openIncidentSummaryQuery)
	if !strings.Contains(plan, "USING INDEX active_incident") {
		t.Fatalf("expected query plan to use active_incident index, got:\n%s", plan)
	}
	if strings.Contains(plan, "USE TEMP B-TREE FOR ORDER BY") {
		t.Fatalf("unexpected temporary B-tree sort in query plan:\n%s", plan)
	}
}

func BenchmarkOpenIncidentSummary(b *testing.B) {
	for _, resolved := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("resolved=%d", resolved), func(b *testing.B) {
			s := openAlertTestStore(b)
			seedIncidents(b, s, resolved, 2, true)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				summary, err := s.OpenIncidentSummary()
				if err != nil {
					b.Fatal(err)
				}
				if summary.Open != 2 || !summary.Critical {
					b.Fatalf("unexpected summary: %+v", summary)
				}
			}
		})
	}
}

const alertCountingDriverName = "sqlite-alert-counter"

var (
	registerAlertCountingDriverOnce sync.Once
	alertReadQueries                atomic.Int64
	alertWriteQueries               atomic.Int64
	alertWriteExecs                 atomic.Int64
	alertWriteTxBegins              atomic.Int64
)

type alertCountingDriver struct {
	base sqlite.Driver
}

func (d *alertCountingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &alertCountingConn{
		Conn:     c,
		readOnly: strings.Contains(name, "_query_only=on"),
	}, nil
}

type alertCountingConn struct {
	driver.Conn
	readOnly bool
}

func (c *alertCountingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.readOnly {
		alertReadQueries.Add(1)
	} else {
		alertWriteQueries.Add(1)
	}
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *alertCountingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !c.readOnly {
		alertWriteExecs.Add(1)
	}
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *alertCountingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *alertCountingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if !c.readOnly {
		alertWriteTxBegins.Add(1)
	}
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func openCountingAlertTestStore(tb testing.TB) *Store {
	tb.Helper()
	registerAlertCountingDriverOnce.Do(func() {
		sql.Register(alertCountingDriverName, &alertCountingDriver{})
	})
	s, err := OpenDriver(filepath.Join(tb.TempDir(), "data"), "", alertCountingDriverName)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	creds := Account{Username: "owner", Salt: make([]byte, 16), Hash: make([]byte, 32)}
	if err = s.Claim(creds); err != nil {
		tb.Fatal(err)
	}
	return s
}

func resetAlertCounters() {
	alertReadQueries.Store(0)
	alertWriteQueries.Store(0)
	alertWriteExecs.Store(0)
	alertWriteTxBegins.Store(0)
}

func buildSteadyStateReports(apps int) []IncidentReport {
	reports := make([]IncidentReport, 0, 6*apps+2)
	reports = append(reports,
		IncidentReport{Incident: Incident{Reason: "Low disk space", Critical: true}},
		IncidentReport{Incident: Incident{Reason: "Certificate expiry or reload failure", Critical: true}},
	)
	for i := 0; i < apps; i++ {
		app := fmt.Sprintf("app-%03d", i)
		reports = append(reports,
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "Temporary traffic ban", Critical: true}},
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "WAF detection burst"}},
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "Maintenance waiting for readiness", Critical: true}},
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "Process memory limit exceeded", Critical: true}},
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "Process restart limit reached", Critical: true}},
			IncidentReport{Incident: Incident{Environment: "prod", App: app, Reason: "Application health check failed", Critical: true}},
		)
	}
	return reports
}

func TestReportBatchQueryPlan(t *testing.T) {
	s := openAlertTestStore(t)
	plan := explainPlan(t, s.readDB, "SELECT environment,app,reason FROM incidents WHERE resolved=0")
	if !strings.Contains(plan, "COVERING INDEX active_incident") {
		t.Fatalf("expected ReportBatch snapshot query to use COVERING INDEX active_incident, got:\n%s", plan)
	}
}

func TestReportBatchQueryCounts(t *testing.T) {
	s := openCountingAlertTestStore(t)
	now := time.Now().Truncate(time.Second)

	// Empty batch executes zero queries.
	resetAlertCounters()
	if err := s.ReportBatch(nil, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportBatch([]IncidentReport{}, now); err != nil {
		t.Fatal(err)
	}
	if alertReadQueries.Load() != 0 || alertWriteQueries.Load() != 0 || alertWriteExecs.Load() != 0 || alertWriteTxBegins.Load() != 0 {
		t.Fatalf("expected 0 queries for empty batch, got read=%d writeQ=%d writeExec=%d writeTx=%d",
			alertReadQueries.Load(), alertWriteQueries.Load(), alertWriteExecs.Load(), alertWriteTxBegins.Load())
	}

	// Steady-state healthy batch across 100 apps executes 1 read query and 0 write queries/txs.
	reports := buildSteadyStateReports(100)
	resetAlertCounters()
	if err := s.ReportBatch(reports, now); err != nil {
		t.Fatal(err)
	}
	if got := alertReadQueries.Load(); got != 1 {
		t.Fatalf("expected 1 read query for steady-state healthy batch, got %d", got)
	}
	if alertWriteQueries.Load() != 0 || alertWriteExecs.Load() != 0 || alertWriteTxBegins.Load() != 0 {
		t.Fatalf("expected 0 write operations for steady-state healthy batch, got writeQ=%d writeExec=%d writeTx=%d",
			alertWriteQueries.Load(), alertWriteExecs.Load(), alertWriteTxBegins.Load())
	}

	// Open 3 incidents in one batch: 1 read query + 1 write tx.
	reports[2].Failed = true
	reports[8].Failed = true
	reports[20].Failed = true
	resetAlertCounters()
	if err := s.ReportBatch(reports, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := alertReadQueries.Load(); got != 1 {
		t.Fatalf("expected 1 read query for transition batch, got %d", got)
	}
	if got := alertWriteTxBegins.Load(); got != 1 {
		t.Fatalf("expected 1 write tx for transition batch, got %d", got)
	}

	// Steady-state batch with 3 already-open incidents still failing: 1 read query, 0 writes.
	resetAlertCounters()
	if err := s.ReportBatch(reports, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := alertReadQueries.Load(); got != 1 {
		t.Fatalf("expected 1 read query for steady-state open batch, got %d", got)
	}
	if alertWriteQueries.Load() != 0 || alertWriteExecs.Load() != 0 || alertWriteTxBegins.Load() != 0 {
		t.Fatalf("expected 0 write operations for steady-state open batch, got writeQ=%d writeExec=%d writeTx=%d",
			alertWriteQueries.Load(), alertWriteExecs.Load(), alertWriteTxBegins.Load())
	}

	// Duplicate keys that cancel out to the current snapshot also skip s.db.
	cancelInc := Incident{Environment: "prod", App: "cancel", Reason: "WAF detection burst"}
	resetAlertCounters()
	if err := s.ReportBatch([]IncidentReport{
		{Incident: cancelInc, Failed: true},
		{Incident: cancelInc, Failed: false},
	}, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := alertReadQueries.Load(); got != 1 {
		t.Fatalf("expected 1 read query for cancelling duplicate batch, got %d", got)
	}
	if alertWriteQueries.Load() != 0 || alertWriteExecs.Load() != 0 || alertWriteTxBegins.Load() != 0 {
		t.Fatalf("expected 0 write operations for cancelling duplicate batch, got writeQ=%d writeExec=%d writeTx=%d",
			alertWriteQueries.Load(), alertWriteExecs.Load(), alertWriteTxBegins.Load())
	}
}

func TestReportBatchNoOpBypassWriteLock(t *testing.T) {
	s := openAlertTestStore(t)
	now := time.Now().Truncate(time.Second)

	runUnderWriteLock := func(t *testing.T, fn func() error) {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err = tx.Exec("INSERT INTO audit(actor,action,target) VALUES('owner','tx.hold','alerts-batch')"); err != nil {
			t.Fatal(err)
		}
		beforeWaits := s.db.Stats().WaitCount
		done := make(chan error, 1)
		go func() {
			done <- fn()
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("no-op ReportBatch blocked behind active s.db write transaction")
		}
		if got := s.db.Stats().WaitCount - beforeWaits; got != 0 {
			t.Fatalf("expected 0 write-pool waits for no-op ReportBatch, got %d", got)
		}
	}

	reports := buildSteadyStateReports(50)
	runUnderWriteLock(t, func() error {
		return s.ReportBatch(reports, now)
	})

	// Open two incidents, then verify steady-state failing batch also bypasses s.db.
	reports[0].Failed = true
	reports[5].Failed = true
	if err := s.ReportBatch(reports, now); err != nil {
		t.Fatal(err)
	}
	runUnderWriteLock(t, func() error {
		return s.ReportBatch(reports, now.Add(time.Minute))
	})
}

func TestReportBatchTransitionsDuplicatesAndRaces(t *testing.T) {
	s := openAlertTestStore(t)
	if err := s.ConfigureAlert("owner", "save", AlertTarget{Name: "ops", Kind: "slack"}, []byte(`{"url":"https://ops.example.test/hook"}`)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	owner := Identity{Username: "owner", Global: true}

	drainDeliveries := func(t *testing.T, at time.Time) []Delivery {
		t.Helper()
		var out []Delivery
		for {
			d, err := s.NextDelivery(at)
			if err == sql.ErrNoRows {
				return out
			}
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, d)
			if err := s.FinishDelivery(d, true, at); err != nil {
				t.Fatal(err)
			}
		}
	}

	incA := Incident{Environment: "prod", App: "api", Reason: "Application health check failed", Critical: true}
	incB := Incident{Environment: "prod", App: "web", Reason: "Temporary traffic ban", Critical: true}
	incC := Incident{Environment: "prod", App: "worker", Reason: "Process restart limit reached", Critical: true}

	// Open A and B together in one batch.
	if err := s.ReportBatch([]IncidentReport{
		{Incident: incA, Failed: true},
		{Incident: incB, Failed: true},
		{Incident: incC, Failed: false},
	}, now); err != nil {
		t.Fatal(err)
	}
	got := drainDeliveries(t, now)
	if len(got) != 2 || got[0].Event != "opened" || got[1].Event != "opened" {
		t.Fatalf("expected 2 opened deliveries, got %+v", got)
	}

	// Trigger reminders at +1h so A and B both have pending reminder deliveries.
	t1 := now.Add(time.Hour)
	if err := s.Remind(t1); err != nil {
		t.Fatal(err)
	}
	var reminderCount int
	if err := s.readDB.QueryRow("SELECT COUNT(*) FROM deliveries WHERE event='reminder'").Scan(&reminderCount); err != nil {
		t.Fatal(err)
	}
	if reminderCount != 2 {
		t.Fatalf("expected 2 queued reminder deliveries, got %d", reminderCount)
	}

	// Mixed batch: resolve A (must clear A's reminder and enqueue recovered), keep B open, open C.
	t2 := t1.Add(time.Minute)
	if err := s.ReportBatch([]IncidentReport{
		{Incident: incA, Failed: false},
		{Incident: incB, Failed: true},
		{Incident: incC, Failed: true},
	}, t2); err != nil {
		t.Fatal(err)
	}
	// B's reminder should remain, A's reminder should be deleted, plus A recovered and C opened.
	got = drainDeliveries(t, t2)
	events := make(map[string]int)
	for _, d := range got {
		events[d.App+":"+d.Event]++
	}
	if len(got) != 3 || events["web:reminder"] != 1 || events["api:recovered"] != 1 || events["worker:opened"] != 1 {
		t.Fatalf("unexpected deliveries after mixed batch: %+v", got)
	}

	// Duplicate keys within a single batch must not create duplicate incidents or deliveries.
	dup1 := Incident{Environment: "prod", App: "dup1", Reason: "WAF detection burst"}
	dup2 := Incident{Environment: "prod", App: "dup2", Reason: "WAF detection burst"}
	t3 := t2.Add(time.Minute)
	if err := s.ReportBatch([]IncidentReport{
		{Incident: dup1, Failed: true},
		{Incident: dup1, Failed: true},
		{Incident: dup2, Failed: true},
		{Incident: dup2, Failed: false},
	}, t3); err != nil {
		t.Fatal(err)
	}
	got = drainDeliveries(t, t3)
	if len(got) != 1 || got[0].App != "dup1" || got[0].Event != "opened" {
		t.Fatalf("expected single dup1 opened delivery, got %+v", got)
	}

	// Duplicate resolve in one batch -> single recovered delivery.
	t4 := t3.Add(time.Minute)
	if err := s.ReportBatch([]IncidentReport{
		{Incident: dup1, Failed: false},
		{Incident: dup1, Failed: false},
	}, t4); err != nil {
		t.Fatal(err)
	}
	got = drainDeliveries(t, t4)
	if len(got) != 1 || got[0].App != "dup1" || got[0].Event != "recovered" {
		t.Fatalf("expected single dup1 recovered delivery, got %+v", got)
	}

	// Concurrent races between ReportBatch and Report on overlapping keys.
	raceA := Incident{Environment: "prod", App: "race-a", Reason: "Process memory limit exceeded", Critical: true}
	raceB := Incident{Environment: "prod", App: "race-b", Reason: "Application health check failed", Critical: true}
	runRace := func(failed bool, at time.Time) {
		const workers = 8
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			useBatch := i%2 == 0
			go func() {
				defer wg.Done()
				<-start
				var err error
				if useBatch {
					err = s.ReportBatch([]IncidentReport{
						{Incident: raceA, Failed: failed},
						{Incident: raceB, Failed: failed},
					}, at)
				} else {
					if e := s.Report(raceA, failed, at); e != nil {
						err = e
					} else {
						err = s.Report(raceB, failed, at)
					}
				}
				if err != nil {
					errs <- err
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent Report/ReportBatch(failed=%v) failed: %v", failed, err)
		}
	}

	t5 := t4.Add(time.Minute)
	runRace(true, t5)
	got = drainDeliveries(t, t5)
	if len(got) != 2 || got[0].Event != "opened" || got[1].Event != "opened" {
		t.Fatalf("expected 2 opened deliveries from concurrent race, got %+v", got)
	}

	t6 := t5.Add(time.Minute)
	runRace(false, t6)
	got = drainDeliveries(t, t6)
	if len(got) != 2 || got[0].Event != "recovered" || got[1].Event != "recovered" {
		t.Fatalf("expected 2 recovered deliveries from concurrent race, got %+v", got)
	}

	// Verify no duplicate open incidents exist for raceA or raceB.
	list, err := s.Incidents(owner)
	if err != nil {
		t.Fatal(err)
	}
	raceCount := 0
	for _, item := range list {
		if item.App == "race-a" || item.App == "race-b" {
			raceCount++
			if item.Resolved != t6.Unix() {
				t.Fatalf("expected resolved race incident %+v at %d", item, t6.Unix())
			}
		}
	}
	if raceCount != 2 {
		t.Fatalf("expected exactly 2 race incidents total, got %d", raceCount)
	}
}

func BenchmarkReportVsReportBatch(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	for _, apps := range []int{100, 500} {
		reports := buildSteadyStateReports(apps)
		b.Run(fmt.Sprintf("apps=%d/Report", apps), func(b *testing.B) {
			s := openCountingAlertTestStore(b)
			resetAlertCounters()
			b.ResetTimer()
			for b.Loop() {
				for _, r := range reports {
					if err := s.Report(r.Incident, r.Failed, now); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(alertReadQueries.Load()+alertWriteQueries.Load())/float64(b.N), "queries/op")
		})
		b.Run(fmt.Sprintf("apps=%d/ReportBatch", apps), func(b *testing.B) {
			s := openCountingAlertTestStore(b)
			resetAlertCounters()
			b.ResetTimer()
			for b.Loop() {
				if err := s.ReportBatch(reports, now); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(alertReadQueries.Load()+alertWriteQueries.Load())/float64(b.N), "queries/op")
		})
	}
}
