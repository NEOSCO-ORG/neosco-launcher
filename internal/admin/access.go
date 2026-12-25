package admin

import (
	"errors"
	"net/http"
	"net/netip"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) localCredentialValid(r *http.Request) bool {
	s.stateMu.Lock()
	token := s.localToken
	s.stateMu.Unlock()
	return token != "" && same(r.Header.Get("X-Neosco-Local-Token"), token)
}

func (s *Server) resetAdminAccess(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !decode(w, r, &req) {
		return
	}
	if !s.localCredentialValid(r) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	if err := s.db.SetAdminAllowlist("local-recovery", state.DefaultAdminAllowlist()); err != nil {
		fail(w, 500, "state", "Cannot restore the admin address allowlist.")
		return
	}
	w.WriteHeader(204)
}

// previewAdminRecovery lets the desktop show the current allowlist, the
// safe merge that adds loopback entries only, and the full loopback reset.
func (s *Server) previewAdminRecovery(w http.ResponseWriter, r *http.Request) {
	if !s.localCredentialValid(r) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	current, err := s.db.AdminAllowlist()
	if err != nil {
		current = []string{}
	}
	proposed, mergeErr := state.AddDefaultAdminAllowlist(current)
	if mergeErr != nil {
		proposed = append([]string{}, current...)
	}
	respond(w, 200, map[string]any{
		"current":  current,
		"proposed": proposed,
		"reset":    state.DefaultAdminAllowlist(),
	})
}

func (s *Server) recoverAdminAccess(w http.ResponseWriter, r *http.Request) {
	if !s.localCredentialValid(r) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	var req struct {
		Reset bool
	}
	if !decode(w, r, &req) {
		return
	}
	previous, err := s.db.AdminAllowlist()
	if err != nil {
		previous = []string{}
	}
	mode := "reset"
	next := state.DefaultAdminAllowlist()
	if !req.Reset {
		mode = "preserve"
		next, err = state.AddDefaultAdminAllowlist(previous)
		if err != nil {
			fail(w, 409, "allowlist", "Cannot preserve the current allowlist. Reset to loopback only instead.")
			return
		}
	}
	if err = s.db.SetAdminAllowlist("local-recovery", next); err != nil {
		fail(w, 500, "state", "Cannot restore the admin address allowlist.")
		return
	}
	respond(w, 200, map[string]any{
		"mode":      mode,
		"previous":  previous,
		"addresses": next,
	})
}

func (s *Server) adminAccess(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		entries, err := s.db.AdminAllowlist()
		if err != nil {
			fail(w, 500, "state", "Cannot read the admin address allowlist.")
			return
		}
		respond(w, 200, map[string]any{"addresses": entries, "currentAddress": remoteHost(r)})
		return
	}
	var req struct {
		Addresses  []string
		KeepAccess bool
	}
	if !decode(w, r, &req) {
		return
	}
	if req.KeepAccess {
		address, err := netip.ParseAddr(remoteHost(r))
		if err != nil {
			fail(w, 400, "address", "Unable to verify your current address.")
			return
		}
		allowed, err := state.AdminAccessAfterChange(req.Addresses, address)
		if err != nil {
			fail(w, 400, "addresses", "Enter 1–64 IP addresses or CIDR prefixes, one per line.")
			return
		}
		if !allowed {
			fail(w, 409, "lockout", "This would block your current address. Add it to the list or explicitly confirm that you want to disconnect.")
			return
		}
	}
	if err := s.db.SetAdminAllowlist(v.user, req.Addresses); err != nil {
		if errors.Is(err, state.ErrInvalid) {
			fail(w, 400, "addresses", "Enter 1–64 IP addresses or CIDR prefixes, one per line.")
			return
		}
		fail(w, 500, "state", "Cannot update the admin address allowlist.")
		return
	}
	w.WriteHeader(204)
}
