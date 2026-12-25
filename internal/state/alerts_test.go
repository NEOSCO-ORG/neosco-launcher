package state

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func openAlertTestStore(t *testing.T) *Store {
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
