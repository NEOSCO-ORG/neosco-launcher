package state

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"
)

type allowlistSnapshot struct {
	entries  []string
	prefixes []netip.Prefix
	err      error
}

// DefaultAdminAllowlist restores local loopback access after an operator
// removes all allowed admin addresses.
func DefaultAdminAllowlist() []string {
	return []string{"127.0.0.1/32", "::1/128"}
}

// AddDefaultAdminAllowlist adds the default loopback entries to a valid
// allowlist without removing existing entries. It returns the normalized list.
func AddDefaultAdminAllowlist(entries []string) ([]string, error) {
	merged, _, err := parseAllowlist(entries)
	if err != nil {
		return nil, err
	}
	for _, fallback := range DefaultAdminAllowlist() {
		found := false
		for _, entry := range merged {
			if entry == fallback {
				found = true
				break
			}
		}
		if !found {
			merged = append(merged, fallback)
		}
	}
	if len(merged) > 64 {
		return nil, ErrInvalid
	}
	return merged, nil
}

func parseAllowlist(entries []string) ([]string, []netip.Prefix, error) {
	if len(entries) == 0 || len(entries) > 64 {
		return nil, nil, ErrInvalid
	}
	seen := make(map[string]struct{}, len(entries))
	normalized := make([]string, 0, len(entries))
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, nil, ErrInvalid
		}
		var prefix netip.Prefix
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil || p.Addr().Zone() != "" {
				return nil, nil, ErrInvalid
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.Zone() != "" {
				return nil, nil, ErrInvalid
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		value := prefix.String()
		if _, ok := seen[value]; !ok {
			seen[value] = struct{}{}
			normalized = append(normalized, value)
			prefixes = append(prefixes, prefix)
		}
	}
	return normalized, prefixes, nil
}

func normalizeAllowlist(entries []string) (string, error) {
	normalized, _, err := parseAllowlist(entries)
	if err != nil {
		return "", err
	}
	return strings.Join(normalized, " "), nil
}

func loadAllowlistSnapshot(raw string) *allowlistSnapshot {
	entries, prefixes, err := parseAllowlist(strings.Fields(raw))
	if err != nil {
		return &allowlistSnapshot{err: err}
	}
	return &allowlistSnapshot{
		entries:  entries,
		prefixes: prefixes,
	}
}

func (s *Store) AdminAllowlist() ([]string, error) {
	snap := s.allowlist.Load()
	if snap == nil {
		return nil, ErrInvalid
	}
	if snap.err != nil {
		return nil, snap.err
	}
	return slices.Clone(snap.entries), nil
}

// AdminAccessAfterChange evaluates a proposed list without changing the
// active policy. Normalize prefixes exactly as the save path does.
func AdminAccessAfterChange(entries []string, address netip.Addr) (bool, error) {
	_, prefixes, err := parseAllowlist(entries)
	if err != nil {
		return false, err
	}
	return allowsAdmin(prefixes, address), nil
}

func (s *Store) AdminAllows(address netip.Addr) (bool, error) {
	snap := s.allowlist.Load()
	if snap == nil {
		return false, ErrInvalid
	}
	if snap.err != nil {
		return false, snap.err
	}
	return allowsAdmin(snap.prefixes, address), nil
}

func allowsAdmin(prefixes []netip.Prefix, address netip.Addr) bool {
	if address.Is4In6() {
		address = address.Unmap()
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (s *Store) SetAdminAllowlist(actor string, entries []string) error {
	normalized, prefixes, err := parseAllowlist(entries)
	if err != nil {
		return err
	}
	raw := strings.Join(normalized, " ")
	s.allowlistMu.Lock()
	defer s.allowlistMu.Unlock()
	if err := s.change(actor, "access.configure", "admin-allowlist", func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE settings SET admin_allow=? WHERE id=1", raw)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	}); err != nil {
		return err
	}
	s.allowlist.Store(&allowlistSnapshot{
		entries:  normalized,
		prefixes: prefixes,
	})
	return nil
}
