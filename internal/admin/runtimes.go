package admin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/runtimes"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) runtimes(w http.ResponseWriter, _ *http.Request, _ session) {
	respond(w, 200, runtimes.Discover(s.db.DataDir()))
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

func (s *Server) installRuntime(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{ Action, Name, Version, Digest string }
	if !decode(w, r, &req) {
		return
	}
	if !s.runtimeJob.TryLock() {
		fail(w, 409, "busy", "Another runtime request is in progress.")
		return
	}
	defer s.runtimeJob.Unlock()
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(6 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin runtime request.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if req.Action == "inspect" {
		pkg, err := runtimes.Resolve(ctx, s.transport, req.Name, req.Version)
		if err != nil {
			fail(w, 422, "distribution", runtimes.ErrDistribution.Error())
			return
		}
		respond(w, 200, pkg)
		return
	}
	if req.Action != "install" || req.Digest == "" {
		fail(w, 400, "settings", "Inspect a distribution and approve its SHA-256 before installing.")
		return
	}
	if err := s.db.Record(v.user, "runtime.request", "launcher"); err != nil {
		appError(w, err)
		return
	}
	item, err := runtimes.Install(ctx, s.transport, s.db.DataDir(), req.Name, req.Version, req.Digest)
	if err != nil {
		s.db.RecordOutcome(v.user, "runtime.failed", "launcher", state.OutcomeFailure)
		switch err {
		case runtimes.ErrStorage, runtimes.ErrInstalled, releases.ErrArchive, releases.ErrLimit, releases.ErrIntegrity:
			fail(w, 422, "runtime", err.Error())
		default:
			fail(w, 422, "distribution", runtimes.ErrDistribution.Error())
		}
		return
	}
	if err = s.db.Record(v.user, "runtime.install", item.Name+"/"+req.Digest); err != nil {
		appError(w, err)
		return
	}
	respond(w, 201, item)
}
