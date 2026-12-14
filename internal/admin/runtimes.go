package admin

import (
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/runtimes"
)

func (s *Server) runtimes(w http.ResponseWriter, _ *http.Request, _ session) {
	respond(w, 200, runtimes.Discover())
}
func (s *Server) setRuntime(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{ Path string }
	if !decode(w, r, &req) {
		return
	}
	if err := s.host.SetExecutable(v.user, r.PathValue("key"), r.PathValue("app"), req.Path); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
