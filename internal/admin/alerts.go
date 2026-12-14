package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/alerts"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/disk"
)

func (s *Server) registerAlerts() {
	s.handleAPI("GET "+api+"alerts", s.global(s.alerts))
	s.handleAPI("POST "+api+"alerts", s.global(s.alerts))
	s.handleAPI("GET "+api+"incidents", s.protect(s.incidents))
	s.handleAPI("POST "+api+"incidents", s.protect(s.incidents))
}
func (s *Server) alerts(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		targets, err := s.db.AlertTargets()
		if err != nil {
			appError(w, err)
			return
		}
		respond(w, 200, targets)
		return
	}
	var req struct {
		Action      string
		Name        string
		Kind        string
		Environment string
		Critical    bool
		alerts.Credentials
	}
	if !decode(w, r, &req) {
		return
	}
	if !envPattern.MatchString(req.Name) || (req.Action == "save" || req.Action == "replace") && !req.Valid(req.Kind) {
		fail(w, 400, "settings", "Check the destination name, credentials and delivery settings.")
		return
	}
	target := state.AlertTarget{Name: req.Name, Kind: req.Kind, Environment: req.Environment, Critical: req.Critical}
	secret, _ := json.Marshal(req.Credentials)
	if err := s.db.ConfigureAlert(v.user, req.Action, target, secret); err != nil {
		if err == state.ErrInvalid {
			fail(w, 400, "settings", "Check the action and selected environment.")
			return
		}
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Server) incidents(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		list, err := s.db.Incidents(v.identity)
		if err != nil {
			appError(w, err)
			return
		}
		respond(w, 200, list)
		return
	}
	var req struct {
		ID                  int64
		Action, Environment string
	}
	if !decode(w, r, &req) {
		return
	}
	role := v.identity.Role(req.Environment)
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	if err := s.db.ActOnIncident(v.identity, req.Environment, req.ID, req.Action); err != nil {
		if err == state.ErrInvalid {
			fail(w, 400, "action", "Choose acknowledge or silence.")
			return
		}
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Server) RunAlerts(ctx context.Context) {
	done := make(chan struct{})
	go func() { defer close(done); alerts.Run(ctx, s.db, nil) }()
	defer func() { <-done }()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.checkIncidents(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) checkIncidents(ctx context.Context, now time.Time) {
	if d, err := disk.Usage(s.db.DataDir()); err == nil {
		s.db.Report(state.Incident{Reason: "Low disk space", Critical: true}, d.Free < 256<<20, now)
	}
	if status := s.host.TLS.Status(); status != nil {
		s.db.Report(state.Incident{Reason: "Certificate expiry or reload failure", Critical: true}, status.Expiring || status.ReloadFailed, now)
	}
	bans, bursts := s.host.Traffic.SecuritySignals(now)
	apps, err := s.db.Applications("")
	if err == nil {
		for _, app := range apps {
			if ctx.Err() != nil {
				return
			}
			key := app.Environment + "/" + app.Key
			s.db.Report(state.Incident{Environment: app.Environment, App: app.Key, Reason: "Temporary traffic ban", Critical: true}, bans[key], now)
			s.db.Report(state.Incident{Environment: app.Environment, App: app.Key, Reason: "WAF detection burst"}, bursts[key], now)
			scheduled, waiting := s.host.Scheduled(app.Environment, app.Key)
			s.db.Report(state.Incident{Environment: app.Environment, App: app.Key, Reason: "Maintenance waiting for readiness", Critical: true}, waiting, now)
			if app.Maintenance || scheduled || app.Active == nil {
				continue
			}
			s.db.Report(state.Incident{Environment: app.Environment, App: app.Key, Reason: "Application health check failed", Critical: true}, !s.host.Healthy(app), now)
		}
	}
	s.db.Remind(now)
}
func (s *Server) reportBackup(env, key string, scheduled, failed bool) {
	reason := "Manual backup failed"
	if scheduled {
		reason = "Scheduled backup or retention failed"
	}
	s.db.Report(state.Incident{Environment: env, App: key, Reason: reason, Critical: scheduled}, failed, time.Now())
}
