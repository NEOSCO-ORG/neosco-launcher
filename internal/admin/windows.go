package admin

import (
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) maintenanceWindow(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	var req struct {
		Action, ID   string
		Apps         []string
		All          bool
		Starts, Ends int64
	}
	if !decode(w, r, &req) {
		return
	}
	var err error
	switch req.Action {
	case "schedule":
		if req.All && len(req.Apps) == 0 {
			req.Apps = []string{""}
		} else {
			if req.All {
				err = state.ErrInvalid
			}
			for _, key := range req.Apps {
				if !envPattern.MatchString(key) {
					err = state.ErrInvalid
				}
			}
		}
		if err == nil {
			err = s.host.Schedule(v.user, env, req.Apps, req.Starts, req.Ends)
		}
	case "cancel", "override":
		if req.Action == "override" && role != "admin" {
			denied(w)
			return
		}
		err = s.host.CancelWindow(v.user, env, req.ID, req.Action == "override")
	default:
		err = state.ErrInvalid
	}
	if err == state.ErrInvalid {
		fail(w, 400, "window", "Choose an environment or applications and an end time after both the start and the current time.")
		return
	}
	if err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
