package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFleetLinksLifecycle(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	link, token, err := s.CreateFleetLink("owner", "Hub primary", "admin", []string{"192.0.2.0/24", "198.51.100.7"})
	if err != nil || !strings.HasPrefix(token, "nsl.") || link.Role != "admin" || len(link.IPAllow) != 2 || link.ID == "" {
		t.Fatal("create link", link, token, err)
	}
	if _, _, err = s.CreateFleetLink("owner", "Hub primary", "viewer", nil); !errors.Is(err, ErrDuplicate) {
		t.Fatal("duplicate name accepted", err)
	}
	for _, tc := range []struct {
		name, role string
		allow      []string
	}{
		{"", "admin", nil},
		{"bad\nname", "admin", nil},
		{"x", "root", nil},
		{"y", "viewer", []string{"bad-address"}},
	} {
		if _, _, err = s.CreateFleetLink("owner", tc.name, tc.role, tc.allow); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid link accepted", tc, err)
		}
	}
	list, err := s.FleetLinks()
	if err != nil || len(list) != 1 || list[0].ID != link.ID || strings.Contains(mustJSON(t, list), token) {
		t.Fatal("link list", list, err)
	}
	// The plaintext token is never stored outside the sealed vault value.
	var sealed []byte
	if err = s.db.QueryRow("SELECT ciphertext FROM secrets WHERE scope='fleet-link' AND owner=? AND field='token'", link.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	secret := strings.Split(token, ".")[2]
	if bytes.Contains(sealed, []byte(secret)) || bytes.Contains(sealed, []byte(token)) {
		t.Fatal("relay credential stored in plaintext")
	}
	got, err := s.AuthenticateFleetLink(token)
	if err != nil || got.ID != link.ID || len(got.IPAllow) != 2 {
		t.Fatal("authenticate", got, err)
	}
	if !s.FleetLinkAllows(got, netip.MustParseAddr("192.0.2.44")) || s.FleetLinkAllows(got, netip.MustParseAddr("203.0.113.1")) || !s.FleetLinkAllows(got, netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("link allowlist")
	}
	for _, bad := range []string{"", "nsl.short.token", "nsl.0000000000000000." + secret, strings.Replace(token, link.ID, "ffffffffffffffff", 1), token + "x"} {
		if _, err = s.AuthenticateFleetLink(bad); !errors.Is(err, FleetErrAuth) {
			t.Fatal("bad token accepted", bad, err)
		}
	}
	rotated, nextToken, err := s.RotateFleetLink("owner", link.ID)
	if err != nil || rotated.ID != link.ID || nextToken == token || rotated.Rotated < link.Rotated || len(rotated.IPAllow) != 2 {
		t.Fatal("rotate", rotated, nextToken, err)
	}
	if _, err = s.AuthenticateFleetLink(token); !errors.Is(err, FleetErrAuth) {
		t.Fatal("old token still valid", err)
	}
	if got, err = s.AuthenticateFleetLink(nextToken); err != nil || got.ID != link.ID || got.LastUsed == 0 {
		t.Fatal("rotated token rejected", got, err)
	}
	if _, _, err = s.RotateFleetLink("owner", "0000000000000000"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing link rotated", err)
	}
	if err = s.RevokeFleetLink("owner", "bad"); !errors.Is(err, ErrMissing) {
		t.Fatal("invalid link revoked", err)
	}
	if err = s.RevokeFleetLink("owner", link.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.AuthenticateFleetLink(nextToken); !errors.Is(err, FleetErrAuth) {
		t.Fatal("revoked token accepted", err)
	}
	if err = s.RevokeFleetLink("owner", link.ID); !errors.Is(err, ErrMissing) {
		t.Fatal("double revoke", err)
	}
	if err = s.RecordRelay("relay:owner@192.0.2.10", "192.0.2.10", "fleet.relay", "GET overview", OutcomeSuccess); err != nil {
		t.Fatal(err)
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Source != "192.0.2.10" || events[0].Action != "fleet.relay" {
		t.Fatal("relay audit source", events, err)
	}
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestFleetSpokesEncryptionAndUpdates(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sp := FleetSpoke{Key: "spoke-a", Name: "Spoke A", URL: "https://spoke.example.test", AllowHTTP: false, CAPEM: "synthetic-ca"}
	if err = s.SetFleetSpoke("owner", sp, "", true); !errors.Is(err, ErrInvalid) {
		t.Fatal("create without credential", err)
	}
	if err = s.SetFleetSpoke("owner", sp, "credential-one", true); err != nil {
		t.Fatal(err)
	}
	if err = s.SetFleetSpoke("owner", sp, "other", true); !errors.Is(err, ErrDuplicate) {
		t.Fatal("duplicate spoke", err)
	}
	list, err := s.FleetSpokes()
	if err != nil || len(list) != 1 || !list[0].HasCredential || strings.Contains(mustJSON(t, list), "credential-one") {
		t.Fatal("spoke list", list, err)
	}
	_, credential, err := s.FleetSpoke("spoke-a")
	if err != nil || credential != "credential-one" {
		t.Fatal("stored credential", credential, err)
	}
	var sealed []byte
	if err = s.db.QueryRow("SELECT ciphertext FROM secrets WHERE scope='fleet-spoke' AND owner='spoke-a'").Scan(&sealed); err != nil || bytes.Contains(sealed, []byte("credential-one")) {
		t.Fatal("spoke credential plaintext", err)
	}
	// Updating other fields with an empty write-only credential preserves it.
	sp.Name = "Renamed"
	if err = s.SetFleetSpoke("owner", sp, "", false); err != nil {
		t.Fatal(err)
	}
	if _, credential, err = s.FleetSpoke("spoke-a"); err != nil || credential != "credential-one" {
		t.Fatal("empty update erased credential", credential, err)
	}
	if err = s.SetFleetSpoke("owner", sp, "credential-two", false); err != nil {
		t.Fatal(err)
	}
	if _, credential, err = s.FleetSpoke("spoke-a"); err != nil || credential != "credential-two" {
		t.Fatal("credential replacement", credential, err)
	}
	if err = s.SetFleetSpoke("owner", FleetSpoke{Key: "missing", Name: "x", URL: "https://x.test"}, "credential", false); !errors.Is(err, ErrMissing) {
		t.Fatal("missing spoke update", err)
	}
	for _, bad := range []FleetSpoke{
		{Key: "Bad Key", Name: "x", URL: "https://x.test"},
		{Key: "neosco-launcher", Name: "x", URL: "https://x.test"},
		{Key: "ok", Name: "", URL: "https://x.test"},
		{Key: "ok", Name: "x", URL: ""},
	} {
		if err = s.SetFleetSpoke("owner", bad, "credential", true); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid spoke accepted", bad, err)
		}
	}
	// Key rotation re-encrypts fleet credentials and leaves them usable.
	if err = s.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	if _, credential, err = s.FleetSpoke("spoke-a"); err != nil || credential != "credential-two" {
		t.Fatal("credential after key rotation", credential, err)
	}
	if err = s.DeleteFleetSpoke("owner", "spoke-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.FleetSpoke("spoke-a"); !errors.Is(err, ErrMissing) {
		t.Fatal("deleted spoke still present", err)
	}
	if err = s.DeleteFleetSpoke("owner", "spoke-a"); !errors.Is(err, ErrMissing) {
		t.Fatal("double delete", err)
	}
}

func TestAuthenticateFleetLinkThrottlesLastUsed(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	link, token, err := s.CreateFleetLink("owner", "Hub throttle", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	readLastUsed := func() int64 {
		t.Helper()
		var v int64
		if err := s.db.QueryRow("SELECT last_used FROM fleet_links WHERE id=?", link.ID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := readLastUsed(); got != 0 {
		t.Fatalf("expected initial last_used=0, got %d", got)
	}

	// First authentication persists a non-zero last_used timestamp.
	first, err := s.AuthenticateFleetLink(token)
	if err != nil {
		t.Fatal(err)
	}
	if first.LastUsed <= 0 {
		t.Fatalf("expected non-zero last_used after first auth, got %d", first.LastUsed)
	}
	if dbVal := readLastUsed(); dbVal != first.LastUsed {
		t.Fatalf("expected persisted last_used=%d, got %d", first.LastUsed, dbVal)
	}

	// Follow-up calls within the 60s cooldown skip redundant s.db writes.
	withinCooldown := time.Now().Unix() - 30
	if _, err := s.db.Exec("UPDATE fleet_links SET last_used=? WHERE id=?", withinCooldown, link.ID); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		got, err := s.AuthenticateFleetLink(token)
		if err != nil {
			t.Fatal(err)
		}
		if got.LastUsed != withinCooldown {
			t.Fatalf("expected throttled auth to preserve last_used=%d, got %d", withinCooldown, got.LastUsed)
		}
	}
	if dbVal := readLastUsed(); dbVal != withinCooldown {
		t.Fatalf("expected s.db last_used to remain %d during cooldown, got %d", withinCooldown, dbVal)
	}

	// Once the 60s cooldown has elapsed, the next authentication updates last_used.
	beforeBoundary := time.Now().Unix()
	expired := beforeBoundary - fleetLinkLastUsedCooldown
	if _, err := s.db.Exec("UPDATE fleet_links SET last_used=? WHERE id=?", expired, link.ID); err != nil {
		t.Fatal(err)
	}
	refreshed, err := s.AuthenticateFleetLink(token)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.LastUsed < beforeBoundary {
		t.Fatalf("expected refreshed last_used >= %d after cooldown, got %d", beforeBoundary, refreshed.LastUsed)
	}
	if dbVal := readLastUsed(); dbVal != refreshed.LastUsed {
		t.Fatalf("expected persisted refreshed last_used=%d, got %d", refreshed.LastUsed, dbVal)
	}
}

func TestAuthenticateFleetLinkReadDBContention(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	link, token, err := s.CreateFleetLink("owner", "Hub contention", "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Prime last_used so steady-state authentication runs on s.readDB only.
	if _, err := s.AuthenticateFleetLink(token); err != nil {
		t.Fatal(err)
	}

	// Measure 8-worker steady-state throughput and latency (200 ops).
	const workers = 8
	const opsPerWorker = 25
	latencies := make([]time.Duration, workers*opsPerWorker)
	errs := make(chan error, workers*opsPerWorker)
	startAll := time.Now()
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			base := worker * opsPerWorker
			for i := range opsPerWorker {
				opStart := time.Now()
				if _, err := s.AuthenticateFleetLink(token); err != nil {
					errs <- err
					return
				}
				latencies[base+i] = time.Since(opStart)
			}
		}(w)
	}
	wg.Wait()
	totalDur := time.Since(startAll)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	slices.Sort(latencies)
	p50 := latencies[len(latencies)/2]
	p95 := latencies[(len(latencies)*95)/100]
	opsPerSec := float64(len(latencies)) / totalDur.Seconds()

	// Hold an active write transaction on s.db for 50ms and verify steady-state
	// AuthenticateFleetLink completes on s.readDB in under 5ms.
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		tx, err := s.db.Begin()
		if err != nil {
			close(started)
			done <- err
			return
		}
		if _, err := tx.Exec("UPDATE fleet_links SET name=name WHERE id=?", link.ID); err != nil {
			_ = tx.Rollback()
			close(started)
			done <- err
			return
		}
		close(started)
		time.Sleep(50 * time.Millisecond)
		done <- tx.Commit()
	}()
	<-started
	stallStart := time.Now()
	if _, err := s.AuthenticateFleetLink(token); err != nil {
		t.Fatal(err)
	}
	stallDur := time.Since(stallStart)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("8-worker steady-state: %.1f ops/s (p50=%v, p95=%v); 50ms write-tx stall=%v", opsPerSec, p50, p95, stallDur)
	if stallDur >= 5*time.Millisecond {
		t.Fatalf("AuthenticateFleetLink stalled behind s.db write transaction: %v (want < 5ms)", stallDur)
	}
}

func TestFleetSpokesWithCredentials(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Empty fleet returns empty slices for both nil and explicit key filters.
	got, err := s.FleetSpokesWithCredentials(nil)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty fleet nil keys: got %#v, err=%v", got, err)
	}
	got, err = s.FleetSpokesWithCredentials([]string{"missing"})
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty fleet explicit keys: got %#v, err=%v", got, err)
	}

	// Insert spokes out of order to verify ORDER BY s.name, s.key.
	for _, tc := range []struct {
		sp   FleetSpoke
		cred string
	}{
		{FleetSpoke{Key: "spoke-c", Name: "Charlie", URL: "https://c.example.test"}, "cred-c"},
		{FleetSpoke{Key: "spoke-b", Name: "Alpha", URL: "https://b.example.test"}, "cred-b"},
		{FleetSpoke{Key: "spoke-a", Name: "Alpha", URL: "https://a.example.test", AllowHTTP: true, CAPEM: "synthetic-ca"}, "cred-a"},
	} {
		if err = s.SetFleetSpoke("owner", tc.sp, tc.cred, true); err != nil {
			t.Fatal(err)
		}
	}

	got, err = s.FleetSpokesWithCredentials(nil)
	if err != nil || len(got) != 3 {
		t.Fatalf("all spokes: got %d, err=%v", len(got), err)
	}
	wantOrder := []struct{ key, cred string }{
		{"spoke-a", "cred-a"},
		{"spoke-b", "cred-b"},
		{"spoke-c", "cred-c"},
	}
	for i, w := range wantOrder {
		if got[i].Spoke.Key != w.key || !got[i].Spoke.HasCredential || !got[i].ValidCredential || got[i].Credential != w.cred {
			t.Fatalf("index %d: got %+v, want key=%s cred=%s", i, got[i], w.key, w.cred)
		}
	}
	if !got[0].Spoke.AllowHTTP || got[0].Spoke.CAPEM != "synthetic-ca" {
		t.Fatalf("spoke-a metadata mismatch: %+v", got[0].Spoke)
	}

	// Explicit key subset filters to matching rows and ignores unknown keys.
	subset, err := s.FleetSpokesWithCredentials([]string{"spoke-c", "spoke-a", "unknown"})
	if err != nil || len(subset) != 2 {
		t.Fatalf("subset: got %+v, err=%v", subset, err)
	}
	if subset[0].Spoke.Key != "spoke-a" || subset[0].Credential != "cred-a" || subset[1].Spoke.Key != "spoke-c" || subset[1].Credential != "cred-c" {
		t.Fatalf("subset order/values: %+v", subset)
	}

	// Missing secret row and corrupt ciphertext are reported per row without failing the batch.
	if _, err = s.db.Exec("DELETE FROM secrets WHERE scope='fleet-spoke' AND owner='spoke-b' AND field='credential'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec("UPDATE secrets SET ciphertext=? WHERE scope='fleet-spoke' AND owner='spoke-c' AND field='credential'", []byte("corrupt-ciphertext")); err != nil {
		t.Fatal(err)
	}
	got, err = s.FleetSpokesWithCredentials(nil)
	if err != nil || len(got) != 3 {
		t.Fatalf("after missing/corrupt: got %d, err=%v", len(got), err)
	}
	if !got[0].Spoke.HasCredential || !got[0].ValidCredential || got[0].Credential != "cred-a" {
		t.Fatalf("spoke-a should stay valid: %+v", got[0])
	}
	if got[1].Spoke.HasCredential || got[1].ValidCredential || got[1].Credential != "" {
		t.Fatalf("spoke-b missing secret mismatch: %+v", got[1])
	}
	if !got[2].Spoke.HasCredential || got[2].ValidCredential || got[2].Credential != "" {
		t.Fatalf("spoke-c corrupt secret mismatch: %+v", got[2])
	}

	// Repair corrupt secret, rotate master key, and confirm batched decryption still works.
	if err = s.SetFleetSpoke("owner", FleetSpoke{Key: "spoke-c", Name: "Charlie", URL: "https://c.example.test"}, "cred-c-rotated", false); err != nil {
		t.Fatal(err)
	}
	if err = s.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	got, err = s.FleetSpokesWithCredentials([]string{"spoke-a", "spoke-c"})
	if err != nil || len(got) != 2 {
		t.Fatalf("after RotateKey: got %+v, err=%v", got, err)
	}
	if !got[0].ValidCredential || got[0].Credential != "cred-a" || !got[1].ValidCredential || got[1].Credential != "cred-c-rotated" {
		t.Fatalf("credentials after RotateKey: %+v", got)
	}
}
