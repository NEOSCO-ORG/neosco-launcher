package state

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAdminAllowlist(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entries, err := s.AdminAllowlist()
	if err != nil || len(entries) != 2 || entries[0] != "127.0.0.1/32" || entries[1] != "::1/128" {
		t.Fatal("default allowlist", entries, err)
	}
	for address, want := range map[string]bool{"127.0.0.1": true, "::1": true, "192.0.2.1": false} {
		allowed, err := s.AdminAllows(netip.MustParseAddr(address))
		if err != nil || allowed != want {
			t.Fatal("default check", address, allowed, want, err)
		}
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = "192.0.2.1"
	}
	for _, bad := range [][]string{nil, {}, {"not-an-ip"}, {"192.0.2.1/33"}, {"fe80::1%eth0"}, many} {
		if err = s.SetAdminAllowlist("owner", bad); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid allowlist accepted", bad, err)
		}
	}
	if err = s.SetAdminAllowlist("owner", []string{"192.0.2.5", "10.0.0.0/8", "10.0.0.1/8"}); err != nil {
		t.Fatal(err)
	}
	entries, err = s.AdminAllowlist()
	if err != nil || len(entries) != 2 || entries[0] != "192.0.2.5/32" || entries[1] != "10.0.0.0/8" {
		t.Fatal("normalized allowlist", entries, err)
	}
	for address, want := range map[string]bool{"192.0.2.5": true, "10.2.3.4": true, "127.0.0.1": false} {
		allowed, err := s.AdminAllows(netip.MustParseAddr(address))
		if err != nil || allowed != want {
			t.Fatal("allowlist check", address, allowed, want, err)
		}
	}
	events, err := s.Audit()
	if err != nil || len(events) == 0 || events[0].Action != "access.configure" || events[0].Target != "admin-allowlist" {
		t.Fatal("allowlist audit", events, err)
	}
}

func TestAddDefaultAdminAllowlistPreservesOtherEntries(t *testing.T) {
	merged, err := AddDefaultAdminAllowlist([]string{"192.0.2.5", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.5/32 ::1/128 127.0.0.1/32"
	if joined := strings.Join(merged, " "); joined != want {
		t.Fatalf("merged allowlist = %q, want %q", joined, want)
	}
	if _, err = AddDefaultAdminAllowlist(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty existing allowlist accepted")
	}
	if _, err = AddDefaultAdminAllowlist([]string{"bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("invalid existing allowlist accepted")
	}
	full := make([]string, 63)
	for i := range full {
		full[i] = fmt.Sprintf("10.0.%d.%d/32", i/200, i%200+1)
	}
	full = append(full, "127.0.0.1/32")
	if _, err = AddDefaultAdminAllowlist(full); !errors.Is(err, ErrInvalid) {
		t.Fatal("full allowlist accepted an extra loopback entry")
	}
}

func TestAdminAllowlistStartupAndDefensiveCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminAllowlist("owner", []string{"192.0.2.5", "10.0.0.0/8"}); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	entries, err := reopened.AdminAllowlist()
	if err != nil || strings.Join(entries, " ") != "192.0.2.5/32 10.0.0.0/8" {
		t.Fatalf("reopened allowlist = (%v, %v)", entries, err)
	}
	// Mutating the returned slice must not affect the cached snapshot.
	entries[0] = "0.0.0.0/0"
	fresh, err := reopened.AdminAllowlist()
	if err != nil || strings.Join(fresh, " ") != "192.0.2.5/32 10.0.0.0/8" {
		t.Fatalf("cached allowlist mutated via returned slice: (%v, %v)", fresh, err)
	}

	for address, want := range map[string]bool{
		"192.0.2.5":        true,
		"::ffff:192.0.2.5": true,
		"10.1.2.3":         true,
		"127.0.0.1":        false,
	} {
		allowed, err := reopened.AdminAllows(netip.MustParseAddr(address))
		if err != nil || allowed != want {
			t.Fatalf("AdminAllows(%s) = (%v, %v), want (%v, nil)", address, allowed, err, want)
		}
	}
}

func TestAdminAllowlistInvalidStoredRecovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored string
	}{
		{name: "empty", stored: ""},
		{name: "whitespace", stored: "   "},
		{name: "corrupt", stored: "127.0.0.1/32 not-an-ip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "data")
			s, err := Open(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec("UPDATE settings SET admin_allow=? WHERE id=1", tc.stored); err != nil {
				s.Close()
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			reopened, err := Open(dir, "")
			if err != nil {
				t.Fatalf("Open failed with invalid stored allowlist %q: %v", tc.stored, err)
			}
			defer reopened.Close()

			if entries, err := reopened.AdminAllowlist(); !errors.Is(err, ErrInvalid) || entries != nil {
				t.Fatalf("AdminAllowlist() = (%v, %v), want (nil, ErrInvalid)", entries, err)
			}
			if allowed, err := reopened.AdminAllows(netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrInvalid) || allowed {
				t.Fatalf("AdminAllows(127.0.0.1) = (%v, %v), want (false, ErrInvalid)", allowed, err)
			}

			if err := reopened.SetAdminAllowlist("local-recovery", DefaultAdminAllowlist()); err != nil {
				t.Fatalf("SetAdminAllowlist recovery failed: %v", err)
			}
			entries, err := reopened.AdminAllowlist()
			if err != nil || strings.Join(entries, " ") != "127.0.0.1/32 ::1/128" {
				t.Fatalf("recovered AdminAllowlist() = (%v, %v)", entries, err)
			}
			if allowed, err := reopened.AdminAllows(netip.MustParseAddr("127.0.0.1")); err != nil || !allowed {
				t.Fatalf("recovered AdminAllows(127.0.0.1) = (%v, %v), want (true, nil)", allowed, err)
			}
		})
	}
}

func TestAdminAllowlistFailedWriteKeepsPriorSnapshot(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.SetAdminAllowlist("owner", []string{"192.0.2.10/32"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TEMP TRIGGER fail_admin_allow BEFORE UPDATE OF admin_allow ON settings BEGIN SELECT RAISE(ABORT, 'simulated failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminAllowlist("owner", []string{"198.51.100.1/32"}); err == nil {
		t.Fatal("expected SetAdminAllowlist to fail when update trigger aborts")
	}

	entries, err := s.AdminAllowlist()
	if err != nil || strings.Join(entries, " ") != "192.0.2.10/32" {
		t.Fatalf("AdminAllowlist after failed write = (%v, %v), want [192.0.2.10/32]", entries, err)
	}
	if allowed, err := s.AdminAllows(netip.MustParseAddr("192.0.2.10")); err != nil || !allowed {
		t.Fatalf("prior address rejected after failed write: (%v, %v)", allowed, err)
	}
	if allowed, err := s.AdminAllows(netip.MustParseAddr("198.51.100.1")); err != nil || allowed {
		t.Fatalf("failed write address allowed: (%v, %v)", allowed, err)
	}

	if _, err := s.db.Exec(`DROP TRIGGER temp.fail_admin_allow`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdminAllowlist("owner", []string{"198.51.100.1/32"}); err != nil {
		t.Fatal(err)
	}
	if allowed, err := s.AdminAllows(netip.MustParseAddr("198.51.100.1")); err != nil || !allowed {
		t.Fatalf("updated address rejected after trigger removed: (%v, %v)", allowed, err)
	}
}

func TestAdminAllowlistConcurrentAccess(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	lists := [][]string{
		{"127.0.0.1/32", "::1/128"},
		{"192.0.2.1/32", "10.0.0.0/8"},
		{"198.51.100.0/24", "2001:db8::/32"},
	}
	addrs := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("198.51.100.42"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("::ffff:10.1.2.3"),
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)

	for w := range 2 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 25 {
				list := lists[(worker+i)%len(lists)]
				if err := s.SetAdminAllowlist("owner", list); err != nil {
					errCh <- fmt.Errorf("SetAdminAllowlist: %w", err)
					return
				}
			}
		}(w)
	}

	for r := range 4 {
		wg.Add(1)
		go func(reader int) {
			defer wg.Done()
			for i := range 200 {
				if _, err := s.AdminAllows(addrs[(reader+i)%len(addrs)]); err != nil {
					errCh <- fmt.Errorf("AdminAllows: %w", err)
					return
				}
				entries, err := s.AdminAllowlist()
				if err != nil || len(entries) == 0 {
					errCh <- fmt.Errorf("AdminAllowlist: (%v, %w)", entries, err)
					return
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	var persisted string
	if err := s.readDB.QueryRow("SELECT admin_allow FROM settings WHERE id=1").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	cached, err := s.AdminAllowlist()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cached, " "); got != persisted {
		t.Fatalf("cached allowlist %q != persisted allowlist %q", got, persisted)
	}
}

func BenchmarkAdminAllows(b *testing.B) {
	for _, count := range []int{1, 16, 64} {
		b.Run(fmt.Sprintf("entries=%d", count), func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "data"), "")
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			entries := make([]string, count)
			for i := range count {
				entries[i] = fmt.Sprintf("10.0.%d.%d/32", i/200, i%200+1)
			}
			if err := s.SetAdminAllowlist("owner", entries); err != nil {
				b.Fatal(err)
			}
			// Match the last entry to exercise a full scan of the allowlist.
			target := netip.MustParseAddr(fmt.Sprintf("10.0.%d.%d", (count-1)/200, (count-1)%200+1))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				allowed, err := s.AdminAllows(target)
				if err != nil || !allowed {
					b.Fatalf("AdminAllows(%v) = (%v, %v)", target, allowed, err)
				}
			}
		})
	}
}
