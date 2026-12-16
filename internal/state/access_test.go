package state

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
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
