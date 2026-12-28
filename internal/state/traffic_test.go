package state

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestBanMigrationAndAttributionRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "api", Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()

	// Verify additive columns default cleanly for legacy-style inserts.
	if _, err = db.db.Exec("INSERT INTO temporary_bans(id,environment,app,address,expires,level) VALUES('legacy1','lab','api','192.0.2.10',?,1)", now+300); err != nil {
		t.Fatal(err)
	}
	list, err := db.RecentBans(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != "legacy1" || list[0].Source != "auto" || list[0].RuleID != "" || list[0].Score != 0 || list[0].Reason != "" || list[0].Actor != "" {
		t.Fatalf("unexpected legacy ban defaults: %+v", list)
	}

	// Verify attributed auto ban and manual ban round-trip.
	autoBan := Ban{
		ID:          "auto1",
		Environment: "lab",
		App:         "api",
		Address:     "192.0.2.11",
		Expires:     now + 600,
		Level:       2,
		Source:      "auto",
		RuleID:      "script-element",
		Score:       8,
		Reason:      "WAF block",
	}
	manualBan := Ban{
		ID:          "manual1",
		Environment: "lab",
		App:         "api",
		Address:     "192.0.2.12",
		Expires:     now + 900,
		Level:       1,
		Source:      "manual",
		Reason:      "Abusive scraping",
		Actor:       "owner",
	}
	if err = db.Ban(autoBan); err != nil {
		t.Fatal(err)
	}
	if err = db.Ban(manualBan); err != nil {
		t.Fatal(err)
	}

	list, err = db.RecentBans(now)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Ban{}
	for _, b := range list {
		byID[b.ID] = b
	}
	if got := byID["auto1"]; got.Source != "auto" || got.RuleID != "script-element" || got.Score != 8 || got.Reason != "WAF block" || got.Actor != "" {
		t.Fatalf("auto ban mismatch: %+v", got)
	}
	if got := byID["manual1"]; got.Source != "manual" || got.Reason != "Abusive scraping" || got.Actor != "owner" {
		t.Fatalf("manual ban mismatch: %+v", got)
	}

	// Verify UnbanMany removes multiple bans atomically and writes an audit record.
	if err = db.UnbanMany("owner", "lab/api", []Ban{byID["legacy1"], byID["auto1"]}); err != nil {
		t.Fatal(err)
	}
	list, err = db.RecentBans(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != "manual1" {
		t.Fatalf("expected only manual1 remaining, got %+v", list)
	}
	records, err := db.Audit()
	if err != nil || len(records) == 0 || records[0].Action != "traffic.unban" || records[0].Actor != "owner" {
		t.Fatalf("expected traffic.unban audit entry, got %+v (err=%v)", records, err)
	}
	db.Close()

	// Verify migrating an actual schema v48 database to v49 preserves existing rows with defaults.
	migDir := filepath.Join(t.TempDir(), "mig")
	db2, err := Open(migDir, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db2.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db2.ConfigureApp("owner", "lab", "api", Config{Kind: "static"}, true); err != nil {
		t.Fatal(err)
	}
	db2.Close()

	rawDB, err := sql.Open("sqlite", filepath.Join(migDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		"DROP TABLE temporary_bans",
		`CREATE TABLE temporary_bans (
 id TEXT PRIMARY KEY,
 environment TEXT NOT NULL,
 app TEXT NOT NULL,
 address TEXT NOT NULL,
 expires INTEGER NOT NULL,
 level INTEGER NOT NULL CHECK(level BETWEEN 1 AND 7),
 UNIQUE(environment,app,address),
 FOREIGN KEY(environment,app) REFERENCES applications(environment,key)
) STRICT`,
		"CREATE INDEX ban_expiry ON temporary_bans(expires)",
		"PRAGMA user_version=49",
	} {
		if _, err = rawDB.Exec(stmt); err != nil {
			t.Fatal(stmt, err)
		}
	}
	if _, err = rawDB.Exec("INSERT INTO temporary_bans(id,environment,app,address,expires,level) VALUES('pre49','lab','api','198.51.100.7',?,3)", now+600); err != nil {
		t.Fatal(err)
	}
	rawDB.Close()

	db3, err := Open(migDir, "")
	if err != nil {
		t.Fatalf("reopen with migration 049 failed: %v", err)
	}
	defer db3.Close()
	migrated, err := db3.RecentBans(now)
	if err != nil {
		t.Fatal(err)
	}
	if len(migrated) != 1 || migrated[0].ID != "pre49" || migrated[0].Source != "auto" || migrated[0].Level != 3 || migrated[0].RuleID != "" || migrated[0].Reason != "" {
		t.Fatalf("migrated row mismatch: %+v", migrated)
	}
}

func TestChallengeKeyPersistenceAndRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s1, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	k1, err := s1.ChallengeKey()
	if err != nil {
		s1.Close()
		t.Fatal(err)
	}
	if len(k1) != 32 {
		s1.Close()
		t.Fatalf("ChallengeKey length = %d, want 32", len(k1))
	}
	k2, err := s1.ChallengeKey()
	if err != nil || !bytes.Equal(k1, k2) {
		s1.Close()
		t.Fatalf("second ChallengeKey call returned different key (err=%v)", err)
	}
	if err = s1.RotateKey("owner"); err != nil {
		s1.Close()
		t.Fatal(err)
	}
	if err = s1.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	k3, err := s2.ChallengeKey()
	if err != nil || !bytes.Equal(k1, k3) {
		t.Fatalf("ChallengeKey did not survive restart and key rotation (err=%v)", err)
	}
}
