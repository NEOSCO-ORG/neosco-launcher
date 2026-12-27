package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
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
