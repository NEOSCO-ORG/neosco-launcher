package admin

import (
	"context"
	"errors"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) WithHost(host *hosting.Host) {
	s.host = host
	s.handleAPI("GET "+api+"service", s.global(s.hostService))
	s.handleAPI("POST "+api+"stop-all", s.global(s.stopAll))
	s.handleAPI("POST "+api+"service/stop-all", s.localStopAll)
	s.handleAPI("GET "+api+"telemetry", s.global(s.telemetry))
	s.handleAPI("POST "+api+"telemetry", s.global(s.telemetry))
	s.handleAPI("GET "+api+"rum", s.protect(s.browserRUM))
	s.handleAPI("POST "+api+"rum", s.protect(s.browserRUM))
	s.routes.HandleFunc("GET "+Base+"metrics", s.scrape)
	s.handleAPI("GET "+api+"metrics", s.protect(s.metrics))
	s.handleAPI("POST "+api+"metrics", s.protect(s.metrics))
	s.handleAPI("POST "+api+"diagnostics", s.global(s.diagnostics))
	s.handleAPI("POST "+api+"runtimes", s.global(s.installRuntime))
	s.handleAPI("GET "+api+"runtimes", s.global(s.runtimes))
	s.handleAPI("POST "+api+"environments/{key}/apps/{app}/runtime", s.global(s.setRuntime))
	s.handleAPI("POST "+api+"environments/{key}/apps/{app}/retention", s.global(s.retention))
	s.handleAPI("POST "+api+"environments/{key}/apps/{app}/delete", s.protect(s.deleteApplication))
	s.handleAPI("POST "+api+"environments/{key}/apps/{app}/label", s.global(s.labelApplication))
	s.handleAPI("POST "+api+"environments/{key}/maintenance", s.protect(s.maintenanceWindow))
	s.handleAPI("GET "+api+"traffic/bans", s.protect(s.trafficBans))
	s.handleAPI("POST "+api+"traffic/bans", s.protect(s.trafficBans))
	s.handleAPI("GET "+api+"traffic/acknowledgments", s.protect(s.trafficAcknowledgments))
	s.handleAPI("POST "+api+"traffic/acknowledgments", s.protect(s.trafficAcknowledgments))
	s.handleAPI("GET "+api+"traffic/events", s.protect(s.trafficEvents))
	s.handleAPI("GET "+api+"traffic/analytics", s.protect(s.analytics))
	s.handleAPI("GET "+api+"traffic/revisions", s.protect(s.trafficRevisions))
	s.handleAPI("POST "+api+"traffic/rollback", s.protect(s.trafficRollback))
	s.handleAPI("POST "+api+"traffic", s.protect(s.traffic))
	s.handleAPI("POST "+api+"traffic/simulate", s.protect(s.trafficSimulate))
	s.handleAPI("POST "+api+"traffic/countries", s.global(s.reloadCountries))
	s.handleAPI("POST "+api+"traffic/bots", s.global(s.reloadBots))
	s.handleAPI("POST "+api+"traffic/waf-bundle", s.global(s.reloadWAFBundle))
	s.handleAPI("POST "+api+"error-pages", s.protect(s.errorPages))
	s.handleAPI("GET "+api+"environments/{key}/export", s.global(s.export))
	s.handleAPI("POST "+api+"environments/import", s.global(s.importEnvironment))
	s.handleAPI("GET "+api+"shared-secrets", s.global(s.shared))
	s.handleAPI("POST "+api+"shared-secrets", s.global(s.saveShared))
	s.handleAPI("GET "+api+"environments/{key}/shared-secrets", s.protect(s.shared))
	s.handleAPI("POST "+api+"environments/{key}/apps/{app}/shared-secrets", s.protect(s.grantShared))
	s.handleAPI("POST "+api+"environments/{key}/route", s.global(s.route))
	s.handleAPI("POST "+api+"environments/{key}/deploy", s.protect(s.deploy))
	s.handleAPI("POST "+api+"environments/{key}/lifecycle", s.protect(s.controlEnvironment))
	s.handleAPI("POST "+api+"environments/{key}/delete", s.global(s.deleteEnvironment))
	s.handleAPI("POST "+api+"environments/{key}/block", s.global(s.moveEnvironmentBlock))
	path := api + "environments/{key}/apps"
	s.handleAPI("POST "+path+"/{app}/logging", s.global(s.logging))
	s.handleAPI("POST "+path+"/{app}/supervision", s.global(s.supervision))
	s.handleAPI("POST "+path+"/{app}/secrets", s.global(s.secret))
	s.handleAPI("GET "+path+"/{app}/logs", s.protect(s.logs))
	s.handleAPI("GET "+path, s.protect(s.applications))
	s.handleAPI("POST "+path, s.global(s.saveApp))
	s.handleAPI("POST "+path+"/{app}/{action}", s.protect(s.control))
}
func (s *Server) applications(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role == "" {
		denied(w)
		return
	}
	apps, err := s.db.Applications(env)
	if err != nil {
		appError(w, err)
		return
	}
	hasRelease := false
	hasProcess := false
	for _, a := range apps {
		if a.Desired.Release != nil {
			hasRelease = true
		}
		if a.Desired.Kind == "process" {
			hasProcess = true
		}
	}
	var histories map[string][]state.Deployment
	if hasRelease && (role == "admin" || role == "operator") {
		histories, err = s.db.EnvironmentHistory(env)
		if err != nil {
			appError(w, err)
			return
		}
	}
	var secretNames map[string][]string
	var fileVariables map[string][]string
	if v.identity.Global && hasProcess {
		secretNames, err = s.db.EnvironmentSecretNames(env)
		if err != nil {
			appError(w, err)
			return
		}
		fileVariables, err = s.db.EnvironmentFileVariables(env)
		if err != nil {
			appError(w, err)
			return
		}
	}
	result := []map[string]any{}
	environmentRoute := s.host.Route(env, "")
	var active []state.Application
	for _, a := range apps {
		if a.Active != nil && !a.Stopping {
			active = append(active, a)
		}
	}
	health := s.host.HealthyBatch(r.Context(), active)
	for _, a := range apps {
		appRoute := s.host.Route(env, a.Key)
		scheduled, waiting := s.host.Scheduled(env, a.Key)
		desiredState := "stopped"
		if a.Resume != nil || a.Active != nil && !a.Stopping {
			desiredState = "running"
		}
		healthy := health[a.Prefix()]
		row := map[string]any{"observedState": s.host.Observed(a, healthy), "desiredState": desiredState, "scheduled": scheduled, "waiting": waiting, "statusVisible": a.StatusVisible, "route": appRoute, "key": a.Key, "displayName": a.DisplayName, "kind": a.Desired.Kind, "running": a.Active != nil, "maintenance": a.Maintenance, "healthy": healthy, "pending": a.Active != nil && (a.AppliedRevision != a.SecretRevision || !reflect.DeepEqual(*a.Active, a.Desired)), "prefix": "/" + environmentRoute.Alias + "/" + appRoute.Alias + "/"}
		if s.host.TLS.Allows(appRoute.Domain) {
			row["tlsDomain"] = appRoute.Domain
		} else if s.host.TLS.Allows(environmentRoute.Domain) {
			row["tlsDomain"] = environmentRoute.Domain
		}
		if a.Desired.Kind == "process" {
			mode := a.Desired.Probe
			if a.Active != nil {
				mode = a.Active.Probe
			}
			if mode == "" {
				mode = "http"
			}
			row["probe"] = mode
			row["stopping"] = a.Stopping
			row["recovery"] = a.Recovery
			if v.identity.Global {
				row["supervision"] = a.Supervision
				row["stopSignals"] = runtime.GOOS != "windows"
				if a.Active != nil && a.Supervision.MemoryMiB > 0 {
					row["residentBytes"] = hosting.ResidentBytes(a.Process)
				}
			}
		}
		row["resumeRequested"] = a.Resume != nil
		row["portReady"] = s.host.PortReady(appRoute.Port)
		row["parallel"] = a.Active != nil && a.Active.CanOverlap() && a.Desired.CanOverlap()
		if a.Desired.Release != nil {
			row["version"] = a.Desired.Release.Version
		}
		if a.Desired.Release != nil && (role == "admin" || role == "operator") {
			history := histories[a.Key]
			if history == nil {
				history = []state.Deployment{}
			}
			unchanged := a.InstalledUnchanged(history)
			row["installedUnchanged"] = unchanged
			if v.identity.Global || unchanged {
				row["history"] = history
			}
		}
		if v.identity.Global {
			row["desired"] = a.Desired
			if a.Active != nil {
				row["activeApiVersion"] = a.Active.APIVersion
				if a.Active.Release != nil {
					row["activeRelease"] = a.Active.Release
				}
			}
			row["retainArtifacts"] = a.RetainArtifacts
			if a.Desired.Kind == "process" {
				names := secretNames[a.Key]
				if names == nil {
					names = []string{}
				}
				row["secrets"] = names
				files := fileVariables[a.Key]
				if files == nil {
					files = []string{}
				}
				row["fileVariables"] = files
			}
		}
		result = append(result, row)
	}
	payload := map[string]any{"reservedPorts": fmt.Sprintf("%d–%d", s.db.Ports().First, s.db.Ports().Last), "paused": s.host.Paused(env), "windows": s.host.Windows(env), "apps": result, "route": environmentRoute, "address": s.host.Address, "tls": s.host.TLS.Status()}
	if v.identity.Global {
		missing, err := s.db.Missing(env)
		if err != nil {
			appError(w, err)
			return
		}
		payload["missing"] = missing
	}
	respond(w, 200, payload)
}
func (s *Server) saveApp(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Key    string
		Config state.Config
		Create bool
	}
	if !decode(w, r, &req) {
		return
	}
	env := r.PathValue("key")
	if !envPattern.MatchString(req.Key) || !envPattern.MatchString(env) || env == "neosco-launcher" {
		appError(w, hosting.ErrConfiguration)
		return
	}
	err := s.host.Configure(v.user, env, req.Key, req.Config, req.Create)
	if req.Config.Kind == "static" && (errors.Is(err, hosting.ErrConfiguration) || errors.Is(err, hosting.ErrDirectory)) {
		fail(w, 400, "site-path", "Choose a readable public folder outside launcher storage that contains an index.html file.")
		return
	}
	if errors.Is(err, state.ErrInvalid) {
		fail(w, 400, "entry", "Check the process variable names, values and count. Installed packages also need an argument beginning with {release}/.")
		return
	}
	if err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Server) control(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	action := r.PathValue("action")
	var req struct{ Downtime bool }
	if action == "restart" {
		if !decode(w, r, &req) {
			return
		}
	} else if !decode(w, r, &struct{}{}) {
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(12 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin the application action.")
		return
	}
	span := s.observe("application."+r.PathValue("action"), env, r.PathValue("app"))
	var err error
	if action == "restart" {
		err = s.host.Restart(v.user, env, r.PathValue("app"), req.Downtime)
	} else {
		err = s.host.Change(v.user, env, r.PathValue("app"), action)
	}
	span.End(0, err != nil)
	if err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (s *Server) logs(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	content, err := s.host.Logs(env, r.PathValue("app"))
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, map[string]string{"text": content})
}
func appError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hosting.ErrAPI):
		fail(w, 409, "api_compatibility", err.Error())
	case errors.Is(err, hosting.ErrCleanup):
		fail(w, 409, "cleanup", err.Error())
	case errors.Is(err, hosting.ErrBusy):
		fail(w, 409, "busy", err.Error())
	case errors.Is(err, hosting.ErrIdentity):
		fail(w, 409, "identity", "Process identity could not be confirmed. Check the host before continuing.")
	case errors.Is(err, hosting.ErrStart):
		fail(w, 409, "startup", "Check the executable, reserved port, health endpoint and logs.")
	case errors.Is(err, state.ErrDuplicate):
		fail(w, 409, "duplicate", "This key is already in use.")
	case errors.Is(err, state.ErrMissing):
		fail(w, 404, "missing", "Check the environment and application key.")
	case errors.Is(err, hosting.ErrDirectory):
		fail(w, 400, "directory", err.Error())
	case errors.Is(err, hosting.ErrConfiguration):
		fail(w, 400, "settings", "Check the application key and absolute path. Sites need an index.html outside launcher state. Processes need an executable and a valid health check.")
	case errors.Is(err, state.ErrNoPorts):
		fail(w, 409, "ports", "Environment port block is full.")
	case errors.Is(err, hosting.ErrDowntime):
		fail(w, 409, "downtime", "Confirm the service interruption before restarting.")
	case errors.Is(err, hosting.ErrAction):
		fail(w, 409, "transition", "Check the application status and listener before trying again.")
	case errors.Is(err, hosting.ErrConfirmation):
		fail(w, 409, "confirmation", "Confirm that the application will be stopped and its launcher-managed records removed.")
	case errors.Is(err, state.ErrActive):
		fail(w, 409, "transition", "Stop the application before deleting it.")
	default:
		fail(w, 500, "state", "Could not save application state.")
	}
}

func (s *Server) secret(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Name, Value string
		File        *bool
		Clear       bool
	}
	if !decode(w, r, &req) {
		return
	}
	err := s.host.SetSecret(v.user, r.PathValue("key"), r.PathValue("app"), req.Name, req.Value, req.Clear, req.File)
	if errors.Is(err, state.ErrInvalid) {
		fail(w, 400, "secret", "Choose an uppercase, non-reserved variable and a single-line value. A process can receive up to 64 secrets.")
		return
	}
	if err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) deploy(w http.ResponseWriter, r *http.Request, v session) {
	role := v.identity.Role(r.PathValue("key"))
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	var req struct {
		hosting.Approval
		InspectDefaults bool `json:"inspectDefaults"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !v.identity.Global && (req.Create || req.InspectDefaults || len(req.UseDefaults) > 0) {
		denied(w)
		return
	}
	env := r.PathValue("key")
	if !envPattern.MatchString(env) || env == "neosco-launcher" || !envPattern.MatchString(req.App) {
		appError(w, hosting.ErrConfiguration)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin deployment.")
		return
	}
	operation := "deployment"
	if req.InspectDefaults {
		operation = "inspect"
	} else if req.Rollback != 0 {
		operation = "rollback"
	}
	span := s.observe(operation, env, req.App)
	var defaults *hosting.ApplicationDefaults
	var err error
	if req.InspectDefaults {
		defaults, err = s.host.InspectDefaults(ctx, v.identity, env, req.Approval, s.transport)
	} else {
		err = s.host.Deploy(ctx, v.identity, env, req.Approval, s.transport)
	}
	span.End(0, err != nil)
	if err != nil {
		s.db.RecordOutcome(v.user, "deployment.failed", env+"/"+req.App, state.OutcomeFailure)
		switch err {
		case hosting.ErrDefaults, hosting.ErrRequiredVariable, hosting.ErrDowntime, hosting.ErrSchema, state.ErrChannel, hosting.ErrApproval, releases.ErrIntegrity, releases.ErrArchive, releases.ErrLimit, releases.ErrConflict, hosting.ErrSpace:
			fail(w, 422, "package", err.Error())
		case hosting.ErrAPI, hosting.ErrCleanup, hosting.ErrStart, hosting.ErrIdentity, hosting.ErrAction, hosting.ErrBusy, hosting.ErrConfiguration, state.ErrNoPorts, state.ErrDuplicate:
			appError(w, err)
		default:
			sourceError(w, err)
		}
		return
	}
	if req.InspectDefaults {
		respond(w, 200, map[string]any{"defaults": defaults})
		return
	}
	w.WriteHeader(204)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, v session) {
	var route state.Route
	if !decode(w, r, &route) {
		return
	}
	route.Environment = r.PathValue("key")
	if err := s.host.UpdateRoute(v.user, route); err != nil {
		switch err {
		case hosting.ErrPort:
			message := "Port is in use or unavailable. Choose another free loopback port."
			if s.db.Ports().Reserved(route.Port) {
				message = "Port is reserved for management or environment blocks. Choose a port outside the configured range."
			} else if route.Port < 1024 || route.Port > 65535 {
				message = "Choose an application port from 1024 to 65535."
			}
			plan := s.db.Ports()
			message += fmt.Sprintf(" Reserved range %d–%d.", plan.First, plan.Last)
			for i := 0; i < 16; i++ {
				candidate := plan.Last + 1 + i
				if candidate > 65535 {
					candidate = plan.First - 1 - i
				}
				if candidate < 1024 || plan.Reserved(candidate) {
					continue
				}
				l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", candidate))
				if err == nil {
					l.Close()
					message += fmt.Sprintf(" Try %d. Availability is checked again on save.", candidate)
					break
				}
			}
			fail(w, 409, "port", message)
		case state.ErrRoute:
			fail(w, 409, "route", "Choose a unique alias and hostname. Clear the previous default before assigning a new one.")
		case hosting.ErrConfiguration:
			fail(w, 400, "route", "Choose a lowercase public alias, an optional DNS hostname without a port, and a hostname before enabling canonical-domain handling.")
		default:
			appError(w, err)
		}
		return
	}
	w.WriteHeader(204)
}

func (s *Server) supervision(w http.ResponseWriter, r *http.Request, v session) {
	var p state.Supervision
	if !decode(w, r, &p) {
		return
	}
	if !p.Valid() {
		fail(w, 400, "supervision", "Check the stop signal, timeout, retry settings and memory threshold.")
		return
	}
	if err := s.host.SetSupervision(v.user, r.PathValue("key"), r.PathValue("app"), p); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) logging(w http.ResponseWriter, r *http.Request, v session) {
	var p state.LogPolicy
	if !decode(w, r, &p) {
		return
	}
	if !p.Valid() {
		fail(w, 400, "logging", "Choose 1–1024 MiB per file and 1–50 retained archives.")
		return
	}
	if err := s.host.SetLogging(v.user, r.PathValue("key"), r.PathValue("app"), p); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) deleteApplication(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	var req struct{ Confirm bool }
	if !decode(w, r, &req) {
		return
	}
	if err := s.host.DeleteApplication(v.user, env, r.PathValue("app"), req.Confirm); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) moveEnvironmentBlock(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{ Port int }
	if !decode(w, r, &req) {
		return
	}
	err := s.db.MoveEnvironment(v.user, r.PathValue("key"), req.Port)
	switch {
	case err == nil:
		w.WriteHeader(204)
	case errors.Is(err, state.ErrInvalid), errors.Is(err, state.ErrPortBlock):
		fail(w, 409, "port", "Choose an unassigned, aligned block inside the configured range after the management block.")
	case errors.Is(err, state.ErrActive):
		fail(w, 409, "transition", "Stop all applications in the environment before moving its port block.")
	case errors.Is(err, state.ErrMissing):
		fail(w, 404, "missing", "Environment not found.")
	default:
		fail(w, 500, "state", "Unable to move the environment port block.")
	}
}

func (s *Server) deleteEnvironment(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	var req struct{ Confirm bool }
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 409, "confirmation", "Confirm that the environment and its launcher-managed records will be removed.")
		return
	}
	databases, err := s.db.Databases(env)
	if err != nil {
		appError(w, err)
		return
	}
	var reserved []string
	for _, database := range databases {
		slot := env + "/" + database.Key
		if _, busy := s.databaseJobs.LoadOrStore(slot, true); busy {
			for _, held := range reserved {
				s.databaseJobs.Delete(held)
			}
			fail(w, 409, "busy", "Another operation is using a database in this environment.")
			return
		}
		reserved = append(reserved, slot)
	}
	defer func() {
		for _, held := range reserved {
			s.databaseJobs.Delete(held)
		}
	}()
	if err = s.host.DeleteEnvironment(v.user, env, req.Confirm); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) labelApplication(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{ Name string }
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !state.ValidDisplayName(name) {
		fail(w, 400, "label", "Enter an optional display name of up to 80 characters.")
		return
	}
	if err := s.db.SetDisplayName(v.user, r.PathValue("key"), r.PathValue("app"), name); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) retention(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{ Retain int }
	if !decode(w, r, &req) {
		return
	}
	if req.Retain < 1 || req.Retain > 50 {
		fail(w, 400, "retention", "Choose 1–50 retained installed versions.")
		return
	}
	if err := s.host.SetRetention(v.user, r.PathValue("key"), r.PathValue("app"), req.Retain); err != nil {
		appError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) controlEnvironment(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role != "admin" && role != "operator" {
		denied(w)
		return
	}
	var req struct {
		Action   string
		Downtime bool
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Action != "start" && req.Action != "reload" && !req.Downtime {
		fail(w, 409, "downtime", "Confirm the environment interruption first.")
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin the environment action.")
		return
	}
	list, err := s.host.ControlEnvironment(r.Context(), v.user, env, req.Action, req.Downtime)
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, list)
}
