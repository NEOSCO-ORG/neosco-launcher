package state

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
