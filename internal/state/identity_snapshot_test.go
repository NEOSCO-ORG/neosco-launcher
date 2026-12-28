package state

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"
)

var (
	registerIdentityCountDriverOnce sync.Once
	identityQueryCounter            atomic.Int64
)

const identityCountingDriverName = "sqlite-identity-query-counter"

type identityCountingDriver struct {
	base sqlite.Driver
}

func (d *identityCountingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &identityCountingConn{Conn: c}, nil
}

type identityCountingConn struct {
	driver.Conn
}

func (c *identityCountingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	identityQueryCounter.Add(1)
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *identityCountingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *identityCountingConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *identityCountingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func openIdentityCountingStore(t *testing.T, dir string) *Store {
	t.Helper()
	registerIdentityCountDriverOnce.Do(func() {
		sql.Register(identityCountingDriverName, &identityCountingDriver{})
	})
	s, err := OpenDriver(dir, "", identityCountingDriverName)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func assertIdentityMatchesLookup(t *testing.T, s *Store, username string, wantLookupQueries int64) Identity {
	t.Helper()
	identityQueryCounter.Store(0)
	got, err := s.LookupIdentity(username)
	if err != nil {
		t.Fatalf("LookupIdentity(%q) error: %v", username, err)
	}
	if q := identityQueryCounter.Load(); q != 0 {
		t.Fatalf("LookupIdentity(%q) executed %d SQLite queries, want 0", username, q)
	}

	identityQueryCounter.Store(0)
	_, want, err := s.Lookup(username)
	if err != nil {
		t.Fatalf("Lookup(%q) error: %v", username, err)
	}
	if q := identityQueryCounter.Load(); q != wantLookupQueries {
		t.Fatalf("Lookup(%q) executed %d SQLite queries, want %d", username, q, wantLookupQueries)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LookupIdentity(%q) = %+v, want %+v", username, got, want)
	}
	return got
}

func TestLookupIdentityMatchesLookupAcrossStates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s := openIdentityCountingStore(t, dir)
	defer func() {
		if s != nil {
			s.Close()
		}
	}()

	identityQueryCounter.Store(0)
	if _, err := s.LookupIdentity("missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("LookupIdentity(missing) = %v, want sql.ErrNoRows", err)
	}
	if q := identityQueryCounter.Load(); q != 0 {
		t.Fatalf("LookupIdentity(missing) executed %d queries, want 0", q)
	}

	// Claim creates initial global admin.
	if err := s.Claim(Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	owner := assertIdentityMatchesLookup(t, s, "owner", 1)
	if !owner.Global || owner.Disabled || owner.TOTP || len(owner.Roles) != 0 {
		t.Fatalf("unexpected owner identity after Claim: %+v", owner)
	}

	// Create environments and scoped user.
	if _, err := s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("owner", "prod", "Prod"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureUser("owner", Identity{
		Username: "ops",
		Roles:    map[string]string{"lab": "admin", "prod": "viewer"},
	}, &Account{Username: "ops", Salt: []byte{3}, Hash: []byte{4}}, true); err != nil {
		t.Fatal(err)
	}
	ops := assertIdentityMatchesLookup(t, s, "ops", 2)
	if ops.Global || ops.Disabled || ops.Roles["lab"] != "admin" || ops.Roles["prod"] != "viewer" {
		t.Fatalf("unexpected ops identity: %+v", ops)
	}

	// Edit user roles and disable.
	if err := s.ConfigureUser("owner", Identity{
		Username: "ops",
		Disabled: true,
		Roles:    map[string]string{"lab": "operator"},
	}, nil, false); err != nil {
		t.Fatal(err)
	}
	opsDisabled := assertIdentityMatchesLookup(t, s, "ops", 2)
	if !opsDisabled.Disabled || opsDisabled.Revision <= ops.Revision || len(opsDisabled.Roles) != 1 || opsDisabled.Roles["lab"] != "operator" {
		t.Fatalf("unexpected ops identity after disable: %+v", opsDisabled)
	}

	// Re-enable user and reset password.
	if err := s.ConfigureUser("owner", Identity{
		Username: "ops",
		Disabled: false,
		Roles:    map[string]string{"lab": "admin", "prod": "operator"},
	}, &Account{Username: "ops", Salt: []byte{5}, Hash: []byte{6}}, false); err != nil {
		t.Fatal(err)
	}
	opsEnabled := assertIdentityMatchesLookup(t, s, "ops", 2)
	if opsEnabled.Disabled || opsEnabled.Revision <= opsDisabled.Revision {
		t.Fatalf("unexpected ops identity after re-enable: %+v", opsEnabled)
	}

	// TOTP Enroll, ConsumeFactor (verify), ConsumeFactor (disable), and Recover.
	seed := []byte("12345678901234567890")
	now := time.Unix(59, 0)
	codes, err := s.Enroll("owner", seed, "287082", now)
	if err != nil {
		t.Fatal(err)
	}
	ownerTOTP := assertIdentityMatchesLookup(t, s, "owner", 1)
	if !ownerTOTP.TOTP || ownerTOTP.Revision <= owner.Revision {
		t.Fatalf("unexpected owner identity after Enroll: %+v", ownerTOTP)
	}

	later := time.Unix(1111111109, 0)
	if err := s.ConsumeFactor("owner", "081804", later, false); err != nil {
		t.Fatal(err)
	}
	ownerVerified := assertIdentityMatchesLookup(t, s, "owner", 1)
	if !ownerVerified.TOTP || ownerVerified.Revision != ownerTOTP.Revision {
		t.Fatalf("unexpected owner identity after ConsumeFactor verify: %+v", ownerVerified)
	}

	if err := s.ConsumeFactor("owner", codes[0], later, true); err != nil {
		t.Fatal(err)
	}
	ownerNoTOTP := assertIdentityMatchesLookup(t, s, "owner", 1)
	if ownerNoTOTP.TOTP || ownerNoTOTP.Revision <= ownerVerified.Revision {
		t.Fatalf("unexpected owner identity after ConsumeFactor disable: %+v", ownerNoTOTP)
	}

	if _, err := s.Enroll("owner", seed, "287082", now); err != nil {
		t.Fatal(err)
	}
	ownerReenrolled := assertIdentityMatchesLookup(t, s, "owner", 1)
	if !ownerReenrolled.TOTP {
		t.Fatalf("expected TOTP enabled after re-enroll: %+v", ownerReenrolled)
	}

	if err := s.Recover(Account{Username: "owner", Salt: []byte{7}, Hash: []byte{8}}); err != nil {
		t.Fatal(err)
	}
	ownerRecovered := assertIdentityMatchesLookup(t, s, "owner", 1)
	if ownerRecovered.TOTP || ownerRecovered.Revision <= ownerReenrolled.Revision {
		t.Fatalf("unexpected owner identity after Recover: %+v", ownerRecovered)
	}

	// Reopen from disk and verify OpenDriver loads initial snapshot accurately.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = nil

	reopened := openIdentityCountingStore(t, dir)
	defer reopened.Close()
	assertIdentityMatchesLookup(t, reopened, "owner", 1)
	assertIdentityMatchesLookup(t, reopened, "ops", 2)
}

func TestLookupIdentityDefensiveCopy(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Claim(Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureUser("owner", Identity{
		Username: "ops",
		Roles:    map[string]string{"lab": "admin"},
	}, &Account{Username: "ops", Salt: []byte{3}, Hash: []byte{4}}, true); err != nil {
		t.Fatal(err)
	}

	first, err := s.LookupIdentity("ops")
	if err != nil {
		t.Fatal(err)
	}
	first.Roles["lab"] = "viewer"
	first.Roles["injected"] = "admin"

	second, err := s.LookupIdentity("ops")
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Roles) != 1 || second.Roles["lab"] != "admin" {
		t.Fatalf("snapshot mutated through returned map: %+v", second.Roles)
	}
}

func TestLookupIdentityDeleteEnvironmentRoleCascade(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Claim(Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("owner", "other", "Other"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureUser("owner", Identity{
		Username: "scoped",
		Roles:    map[string]string{"lab": "admin", "other": "viewer"},
	}, &Account{Username: "scoped", Salt: []byte{3}, Hash: []byte{4}}, true); err != nil {
		t.Fatal(err)
	}

	before, err := s.LookupIdentity("scoped")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEnvironment("owner", "lab"); err != nil {
		t.Fatal(err)
	}

	after, err := s.LookupIdentity("scoped")
	if err != nil {
		t.Fatal(err)
	}
	if after.Revision != before.Revision {
		t.Fatalf("DeleteEnvironment altered revision: got %d, want %d", after.Revision, before.Revision)
	}
	if _, ok := after.Roles["lab"]; ok {
		t.Fatalf("deleted environment role remained in snapshot: %+v", after.Roles)
	}
	if len(after.Roles) != 1 || after.Roles["other"] != "viewer" {
		t.Fatalf("unexpected roles after DeleteEnvironment: %+v", after.Roles)
	}
}

func TestLookupIdentityConcurrentReadersAndWriters(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Claim(Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfigureUser("owner", Identity{
		Username: "ops",
		Roles:    map[string]string{"lab": "viewer"},
	}, &Account{Username: "ops", Salt: []byte{3}, Hash: []byte{4}}, true); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					u, err := s.LookupIdentity("ops")
					if err != nil {
						t.Errorf("LookupIdentity(ops) error: %v", err)
						return
					}
					u.Roles["mutated"] = "admin"
				}
			}
		}()
	}

	for i := range 20 {
		role := "viewer"
		if i%2 == 1 {
			role = "operator"
		}
		if err := s.ConfigureUser("owner", Identity{
			Username: "ops",
			Roles:    map[string]string{"lab": role},
		}, nil, false); err != nil {
			close(done)
			wg.Wait()
			t.Fatal(err)
		}
	}
	close(done)
	wg.Wait()

	finalID, err := s.LookupIdentity("ops")
	if err != nil {
		t.Fatal(err)
	}
	_, lookupID, err := s.Lookup("ops")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(finalID, lookupID) {
		t.Fatalf("final LookupIdentity = %+v, want %+v", finalID, lookupID)
	}
}
