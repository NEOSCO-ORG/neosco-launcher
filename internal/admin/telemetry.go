package admin

import (
	"context"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/telemetry"
	"net/http"
)

func (s *Server) telemetry(w http.ResponseWriter, r *http.Request, v session) {
	exporter := &s.host.Telemetry
	if r.Method == "GET" {
		respond(w, 200, exporter.Status())
		return
	}
	var req struct {
		Action   string
		Settings *telemetry.Settings
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Settings == nil {
		switch req.Action {
		case "test":
			if err := exporter.Test(r.Context(), s.transport); err != nil {
				fail(w, 422, "collector", err.Error())
				return
			}
			w.WriteHeader(204)
			return
		case "pause", "resume":
			if err := exporter.Pause(s.db, v.user, req.Action == "pause"); err != nil {
				fail(w, 409, "collector", "Cannot update the saved collector. Check the settings and try again.")
				return
			}
			respond(w, 200, exporter.Status())
			return
		}
	}
	if !(req.Action == "enable" && req.Settings != nil || req.Action == "disable" && req.Settings == nil) {
		fail(w, 400, "settings", "Choose enable with collector settings or disable.")
		return
	}
	if err := exporter.Configure(s.db, v.user, req.Settings); err != nil {
		if err == telemetry.ErrSettings {
			fail(w, 400, "settings", err.Error())
			return
		}
		appError(w, err)
		return
	}
	respond(w, 200, exporter.Status())
}

func (s *Server) browserRUM(w http.ResponseWriter, r *http.Request, _ session) {
	if r.Method == "GET" {
		status := s.host.Telemetry.Status()
		respond(w, 200, map[string]any{"enabled": status.Enabled && status.Rum, "version": s.version})
		return
	}
	var batch telemetry.BrowserBatch
	if !decode(w, r, &batch) {
		return
	}
	if err := s.host.Telemetry.AddBrowser(batch); err != nil {
		fail(w, 400, "telemetry", err.Error())
		return
	}
	w.WriteHeader(204)
}

func (s *Server) RunTelemetry(ctx context.Context) {
	s.host.Telemetry.Run(ctx, s.transport, func() []telemetry.Point {
		snapshot, err := s.snapshot(state.Identity{Global: true})
		if err != nil {
			return nil
		}
		return snapshot.points()
	})
}

func (s *Server) observe(name, env, app string) *telemetry.Span {
	if s.host == nil {
		return nil
	}
	return s.host.Telemetry.Start(name, env, app, nil)
}
