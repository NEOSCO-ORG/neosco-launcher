package state

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicyRevisionMigrationPreservesExistingPolicies(t *testing.T) {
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
	if _, err = db.Exec("INSERT INTO settings(id,admin_port) VALUES(1,20000)"); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 48; i++ {
		ddl, err := migrations.ReadFile(fmt.Sprintf("migrations/%03d.sql", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(ddl)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec("INSERT INTO traffic_policy(scope,settings) VALUES('*', ?)", `{"deny":["192.0.2.1"]}`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=48;", applicationID)); err != nil {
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

	policies, err := s.Policies()
	if err != nil {
		t.Fatal(err)
	}
	if policies["*"] != `{"deny":["192.0.2.1"]}` {
		t.Fatalf("existing policy altered by migration: %#v", policies)
	}
	revs, err := s.PolicyRevisions("*", 10)
	if err != nil || len(revs) != 0 {
		t.Fatalf("expected empty revisions after migration, got %#v (%v)", revs, err)
	}
}

func TestPolicyRevisionsAtomicAuditRetentionAndPruneAuditIndependence(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	r1, err := s.SavePolicyRevision("alice", "lab/app", `{"waf":"block"}`, "save", 0)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Version != 1 || r1.Actor != "alice" || r1.Action != "save" || r1.PreviousSettings != "{}" || r1.Settings != `{"waf":"block"}` || r1.RestoredFrom != 0 || r1.CreatedAt == "" {
		t.Fatalf("unexpected r1: %#v", r1)
	}

	// Clearing an override to restore inheritance must also record a revision.
	r2, err := s.SavePolicyRevision("bob", "lab/app", "{}", "save", 0)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Version != 2 || r2.PreviousSettings != `{"waf":"block"}` || r2.Settings != "{}" {
		t.Fatalf("unexpected r2: %#v", r2)
	}
	policies, err := s.Policies()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := policies["lab/app"]; exists {
		t.Fatalf("clearing override should delete traffic_policy row, got %#v", policies)
	}

	// Rollback records a new forward revision referencing restoredFrom.
	r3, err := s.SavePolicyRevision("alice", "lab/app", r1.Settings, "rollback", r1.Version)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Version != 3 || r3.Action != "rollback" || r3.RestoredFrom != 1 || r3.PreviousSettings != "{}" || r3.Settings != `{"waf":"block"}` {
		t.Fatalf("unexpected r3: %#v", r3)
	}

	// Audit entries link to recorded revisions.
	events, err := s.Audit()
	if err != nil || len(events) < 3 {
		t.Fatalf("expected audit events, got %#v (%v)", events, err)
	}
	if events[0].Action != "traffic.rollback" || events[0].Target != "lab/app#v3<-v1" {
		t.Fatalf("unexpected rollback audit event: %#v", events[0])
	}
	if events[1].Action != "traffic.configure" || events[1].Target != "lab/app#v2" {
		t.Fatalf("unexpected clear audit event: %#v", events[1])
	}
	if events[2].Action != "traffic.configure" || events[2].Target != "lab/app#v1" {
		t.Fatalf("unexpected save audit event: %#v", events[2])
	}

	// Invalid actions / restoredFrom combinations are rejected.
	if _, err = s.SavePolicyRevision("alice", "lab/app", "{}", "other", 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for bad action, got %v", err)
	}
	if _, err = s.SavePolicyRevision("alice", "lab/app", "{}", "rollback", 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for rollback without source, got %v", err)
	}
	if _, err = s.SavePolicyRevision("alice", "lab/app", "{}", "save", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for save with source, got %v", err)
	}

	// PruneAudit removes old audit rows without deleting policy revisions.
	oldTime := time.Now().UTC().AddDate(0, 0, -120).Format(time.DateTime)
	if _, err = s.db.Exec("UPDATE audit SET occurred_at=?", oldTime); err != nil {
		t.Fatal(err)
	}
	pruned, err := s.PruneAudit(time.Now().UTC())
	if err != nil || pruned < 3 {
		t.Fatalf("expected PruneAudit to remove old audit rows, pruned=%d err=%v", pruned, err)
	}
	revs, err := s.PolicyRevisions("lab/app", 10)
	if err != nil || len(revs) != 3 {
		t.Fatalf("PruneAudit must not delete policy revisions: got %d (%v)", len(revs), err)
	}

	// Bounded per-scope retention caps revisions at PolicyRevisionRetention without affecting other scopes.
	for i := 1; i <= PolicyRevisionRetention+5; i++ {
		if err = s.SavePolicy("alice", "*", fmt.Sprintf(`{"perMinute":%d}`, i)); err != nil {
			t.Fatal(err)
		}
	}
	globalRevs, err := s.PolicyRevisions("*", PolicyRevisionRetention+10)
	if err != nil {
		t.Fatal(err)
	}
	if len(globalRevs) != PolicyRevisionRetention {
		t.Fatalf("expected %d retained revisions, got %d", PolicyRevisionRetention, len(globalRevs))
	}
	if globalRevs[0].Version != PolicyRevisionRetention+5 || globalRevs[len(globalRevs)-1].Version != 6 {
		t.Fatalf("unexpected retention window: newest=%d oldest=%d", globalRevs[0].Version, globalRevs[len(globalRevs)-1].Version)
	}
	if _, err = s.PolicyRevision("*", 1); !errors.Is(err, ErrMissing) {
		t.Fatalf("expected pruned revision v1 to be ErrMissing, got %v", err)
	}
	// Other scope revisions remain intact.
	appRevs, err := s.PolicyRevisions("lab/app", 10)
	if err != nil || len(appRevs) != 3 {
		t.Fatalf("retention pruning leaked to sibling scope: %d (%v)", len(appRevs), err)
	}
}
