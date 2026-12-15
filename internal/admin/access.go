package admin

import (
	"errors"
	"net/http"
	"net/netip"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) resetAdminAccess(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	token := s.localToken
	s.mu.Unlock()
	if token == "" || !same(r.Header.Get("X-Neosco-Local-Token"), token) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	if err := s.db.SetAdminAllowlist("local-recovery", state.DefaultAdminAllowlist()); err != nil {
		fail(w, 500, "state", "Cannot restore the admin address allowlist.")
		return
	}
	w.WriteHeader(204)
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
