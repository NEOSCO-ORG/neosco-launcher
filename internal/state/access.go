package state

import (
	"database/sql"
	"net/netip"
	"strings"
)

// DefaultAdminAllowlist restores local loopback access after an operator
// removes all allowed admin addresses.
func DefaultAdminAllowlist() []string {
	return []string{"127.0.0.1/32", "::1/128"}
}

// AddDefaultAdminAllowlist adds the default loopback entries to a valid
// allowlist without removing existing entries. It returns the normalized list.
func AddDefaultAdminAllowlist(entries []string) ([]string, error) {
	raw, err := normalizeAllowlist(entries)
	if err != nil {
		return nil, err
	}
	merged := strings.Fields(raw)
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

func normalizeAllowlist(entries []string) (string, error) {
	if len(entries) == 0 || len(entries) > 64 {
		return "", ErrInvalid
	}
	seen := map[string]bool{}
	var normalized []string
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", ErrInvalid
		}
		var prefix netip.Prefix
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil || p.Addr().Zone() != "" {
				return "", ErrInvalid
			}
			prefix = p.Masked()
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil || addr.Zone() != "" {
				return "", ErrInvalid
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		value := prefix.String()
		if !seen[value] {
			seen[value] = true
			normalized = append(normalized, value)
		}
	}
	return strings.Join(normalized, " "), nil
}

func (s *Store) AdminAllowlist() ([]string, error) {
	var raw string
	if err := s.readDB.QueryRow("SELECT admin_allow FROM settings WHERE id=1").Scan(&raw); err != nil {
		return nil, err
	}
	entries := strings.Fields(raw)
	if len(entries) == 0 {
		return nil, ErrInvalid
	}
	return entries, nil
}

// AdminAccessAfterChange evaluates a proposed list without changing the
// active policy. Normalize prefixes exactly as the save path does.
func AdminAccessAfterChange(entries []string, address netip.Addr) (bool, error) {
	raw, err := normalizeAllowlist(entries)
	if err != nil {
		return false, err
	}
	return allowsAdmin(strings.Fields(raw), address)
}

func (s *Store) AdminAllows(address netip.Addr) (bool, error) {
	entries, err := s.AdminAllowlist()
	if err != nil {
		return false, err
	}
	return allowsAdmin(entries, address)
}

func allowsAdmin(entries []string, address netip.Addr) (bool, error) {
	if address.Is4In6() {
		address = address.Unmap()
	}
	for _, entry := range entries {
		var prefix netip.Prefix
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return false, ErrInvalid
			}
			prefix = p
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return false, ErrInvalid
			}
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Contains(address) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) SetAdminAllowlist(actor string, entries []string) error {
	raw, err := normalizeAllowlist(entries)
	if err != nil {
		return err
	}
	return s.change(actor, "access.configure", "admin-allowlist", func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE settings SET admin_allow=? WHERE id=1", raw)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrMissing
		}
		return nil
	})
}
