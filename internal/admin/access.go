package admin

import (
	"errors"
	"net/http"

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
		respond(w, 200, map[string]any{"addresses": entries})
		return
	}
	var req struct{ Addresses []string }
	if !decode(w, r, &req) {
		return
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
