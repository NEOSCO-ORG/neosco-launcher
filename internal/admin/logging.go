package admin

import (
	"errors"
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/launcherlog"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) launcherLogging(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		level, err := s.db.LogLevel()
		if err != nil {
			fail(w, 500, "state", "Cannot read launcher log settings.")
			return
		}
		respond(w, 200, map[string]string{"level": level, "file": launcherlog.Path(s.db.DataDir())})
		return
	}
	var req struct{ Level string }
	if !decode(w, r, &req) {
		return
	}
	if err := s.db.SetLogLevel(v.user, req.Level); err != nil {
		if errors.Is(err, state.ErrInvalid) {
			fail(w, 400, "logging", "Choose debug, info, warn or error.")
			return
		}
		fail(w, 500, "state", "Cannot update launcher log level.")
		return
	}
	if err := launcherlog.SetLevel(req.Level); err != nil {
		fail(w, 500, "logging", "Cannot apply the launcher log level.")
		return
	}
	w.WriteHeader(204)
}
