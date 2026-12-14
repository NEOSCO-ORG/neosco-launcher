package admin

import (
	"errors"
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) status(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		view, err := s.db.Status()
		if err != nil {
			fail(w, 500, "state", "Cannot read public status settings.")
			return
		}
		respond(w, 200, view)
		return
	}
	var req state.StatusUpdate
	if !decode(w, r, &req) {
		return
	}
	if err := s.db.SaveStatus(v.user, req); err != nil {
		if errors.Is(err, state.ErrInvalid) {
			fail(w, 400, "status", "Enter a title of up to 80 characters and choose existing environments or applications.")
			return
		}
		fail(w, 500, "state", "Cannot save public status settings.")
		return
	}
	w.WriteHeader(204)
}
