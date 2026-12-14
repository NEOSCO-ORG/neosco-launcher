package admin

import (
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) shared(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	items, err := s.db.SharedSecrets(env)
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, items)
}
func (s *Server) saveShared(w http.ResponseWriter, r *http.Request, v session) {
	var req state.SharedChange
	if !decode(w, r, &req) {
		return
	}
	sharedResult(w, s.host.SaveShared(v.user, req))
}
func (s *Server) grantShared(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	var req struct {
		Name  string
		Clear bool
	}
	if !decode(w, r, &req) {
		return
	}
	sharedResult(w, s.host.GrantShared(v.user, env, r.PathValue("app"), req.Name, req.Clear))
}
func sharedResult(w http.ResponseWriter, err error) {
	switch err {
	case nil:
		w.WriteHeader(204)
	case state.ErrStale:
		fail(w, 409, "changed", "The secret or its consumers changed. Reopen and review the current grants.")
	case state.ErrInvalid:
		fail(w, 400, "secret", "Check the variable name, single-line value and selected environments. A process can receive up to 64 distinct variables.")
	default:
		appError(w, err)
	}
}
