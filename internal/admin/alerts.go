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
	s.handleAPI("GET "+api+"telegram", s.protect(s.telegram))
	s.handleAPI("POST "+api+"telegram", s.protect(s.telegram))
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
func (s *Server) WithTelegram(receiver alerts.Telegram) { s.telegramReceiver = receiver }
func (s *Server) RunAlerts(ctx context.Context) {
	polling := make(chan struct{})
	go func() { defer close(polling); s.telegramReceiver.Run(ctx, s.db, s.transport) }()
	defer func() { <-polling }()
	done := make(chan struct{})
	go func() { defer close(done); alerts.Run(ctx, s.db, s.transport) }()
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
	var reports []state.IncidentReport
	if d, err := disk.Usage(s.db.DataDir()); err == nil {
		reports = append(reports, state.IncidentReport{
			Incident: state.Incident{Reason: "Low disk space", Critical: true},
			Failed:   d.Free < 256<<20,
		})
	}
	if s.host == nil {
		s.db.ReportBatch(reports, now)
		return
	}
	if status := s.host.TLS.Status(); status != nil {
		reports = append(reports, state.IncidentReport{
			Incident: state.Incident{Reason: "Certificate expiry or reload failure", Critical: true},
			Failed:   status.Expiring || status.ReloadFailed,
		})
	}
	bans, bursts := s.host.Traffic.SecuritySignals(now)
	breakers := s.host.Traffic.BanCircuitBreakers(now)
	apps, err := s.db.Applications("")
	if err == nil {
		var probeApps []state.Application
		for _, app := range apps {
			if ctx.Err() != nil {
				return
			}
			key := app.Environment + "/" + app.Key
			reports = append(reports,
				state.IncidentReport{
					Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "Temporary traffic ban", Critical: true},
					Failed:   bans[key],
				},
				state.IncidentReport{
					Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "Automatic ban circuit breaker open", Critical: true},
					Failed:   breakers[key],
				},
				state.IncidentReport{
					Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "WAF detection burst"},
					Failed:   bursts[key],
				},
			)
			scheduled, waiting := s.host.Scheduled(app.Environment, app.Key)
			reports = append(reports, state.IncidentReport{
				Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "Maintenance waiting for readiness", Critical: true},
				Failed:   waiting,
			})
			if app.Desired.Kind == "process" {
				if app.Active == nil || app.Supervision.MemoryMiB == 0 {
					reports = append(reports, state.IncidentReport{
						Incident: app.MemoryIncident(),
						Failed:   false,
					})
				}
				reports = append(reports, state.IncidentReport{
					Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "Process restart limit reached", Critical: true},
					Failed:   app.Recovery.Blocked && app.Active != nil,
				})
			}
			if s.host.Paused(app.Environment) || app.Stopping || app.Maintenance || scheduled || app.Active == nil {
				continue
			}
			probeApps = append(probeApps, app)
		}
		if len(probeApps) > 0 && ctx.Err() == nil {
			health := s.host.HealthyBatch(ctx, probeApps)
			if ctx.Err() != nil {
				return
			}
			for _, app := range probeApps {
				if ctx.Err() != nil {
					return
				}
				span := s.observe("application.health", app.Environment, app.Key)
				unhealthy := !health[app.Prefix()]
				span.End(0, unhealthy)
				if unhealthy && s.host.Observed(app, false) == "checking" {
					continue
				}
				reports = append(reports, state.IncidentReport{
					Incident: state.Incident{Environment: app.Environment, App: app.Key, Reason: "Application health check failed", Critical: true},
					Failed:   unhealthy,
				})
			}
		}
	}
	s.db.ReportBatch(reports, now)
	s.db.Remind(now)
}
func (s *Server) reportBackup(env, key string, scheduled, failed bool) {
	reason := "Manual backup failed"
	if scheduled {
		reason = "Scheduled backup or retention failed"
	}
	s.db.Report(state.Incident{Environment: env, App: key, Reason: reason, Critical: scheduled}, failed, time.Now())
}

func (s *Server) telegram(w http.ResponseWriter, r *http.Request, v session) {
	allowed := v.identity.Global
	for _, role := range v.identity.Roles {
		if role == "operator" || role == "admin" {
			allowed = true
		}
	}
	if !allowed {
		denied(w)
		return
	}
	if r.Method == "GET" {
		status, err := s.db.TelegramStatus(v.identity)
		status.Webhook = s.telegramReceiver.Webhook()
		if err != nil {
			appError(w, err)
			return
		}
		respond(w, 200, status)
		return
	}
	var req struct{ Action, Target string }
	if !decode(w, r, &req) {
		return
	}
	var err error
	var code string
	switch req.Action {
	case "enable", "disable":
		if !v.identity.Global {
			denied(w)
			return
		}
		if req.Action == "enable" && !envPattern.MatchString(req.Target) || req.Action == "disable" && req.Target != "" {
			err = state.ErrInvalid
		} else {
			err = s.db.SetReceiver(v.identity, req.Target)
		}
	case "code", "unlink":
		code, err = s.db.TelegramCode(v.identity, req.Action == "unlink")
	default:
		err = state.ErrInvalid
	}
	if err == state.ErrInvalid {
		fail(w, 400, "settings", "Select an eligible Telegram destination and check its connection and scope.")
		return
	}
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, map[string]string{"code": code})
}
