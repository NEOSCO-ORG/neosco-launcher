package admin

import (
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
	"net/http"
)

func (s *Server) traffic(w http.ResponseWriter, r *http.Request, v session) {
	var req traffic.Input
	if !decode(w, r, &req) {
		return
	}
	if v.identity.Role(req.Environment) != "admin" {
		denied(w)
		return
	}
	view, err := s.host.Traffic.Edit(v.user, req)
	switch err {
	case nil:
		respond(w, 200, view)
	case traffic.ErrPolicy:
		fail(w, 400, "settings", err.Error())
	case traffic.ErrRevision:
		fail(w, 409, "revision", err.Error())
	default:
		appError(w, err)
	}
}
