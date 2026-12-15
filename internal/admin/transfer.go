package admin

import (
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) export(w http.ResponseWriter, r *http.Request, v session) {
	p, err := s.db.Export(v.user, r.PathValue("key"))
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, p)
}

func (s *Server) importEnvironment(w http.ResponseWriter, r *http.Request, v session) {
	var p state.Portable
	if !decode(w, r, &p) {
		return
	}
	if len(p.Overrides) > 0 && s.host.Traffic.ValidateTransfer(p) != nil {
		fail(w, 400, "template", "Check the scoped traffic settings and error pages.")
		return
	}
	e, err := s.db.Import(v.user, p)
	switch err {
	case state.ErrInvalid:
		fail(w, 400, "template", "Check the template version, environment name, application keys, aliases, settings and secret names.")
	case state.ErrDuplicate:
		fail(w, 409, "duplicate", "Choose an unused environment key and distinct application keys and aliases.")
	case nil:
		if len(p.Overrides) > 0 {
			if err = s.host.Traffic.Reload(); err != nil {
				appError(w, err)
				return
			}
		}
		if err = s.host.RefreshRoutes(); err != nil {
			appError(w, err)
			return
		}
		respond(w, 201, e)
	default:
		appError(w, err)
	}
}
