package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

func (s *Server) traffic(w http.ResponseWriter, r *http.Request, v session) {
	var req traffic.Input
	if !decode(w, r, &req) {
		return
	}
	if v.identity.Role(req.Environment) != "admin" {
		denied(w)
		return
	}
	view, err := s.host.Traffic.Edit(v.user, req)
	switch {
	case err == nil:
		if req.Action == "save" {
			s.publishChange([]string{"traffic", "audit"}, req.Environment)
		}
		respond(w, 200, view)
	case errors.Is(err, traffic.ErrPolicy):
		fail(w, 400, "settings", err.Error())
	case errors.Is(err, traffic.ErrRevision):
		fail(w, 409, "revision", err.Error())
	default:
		appError(w, err)
	}
}

func (s *Server) trafficSimulate(w http.ResponseWriter, r *http.Request, v session) {
	var req traffic.SimulationInput
	if !decode(w, r, &req) {
		return
	}
	if v.identity.Role(req.Environment) != "admin" {
		denied(w)
		return
	}
	report, err := s.host.Traffic.Simulate(req)
	switch err {
	case nil:
		respond(w, 200, report)
	case traffic.ErrPolicy:
		fail(w, 400, "settings", err.Error())
	case traffic.ErrSample:
		fail(w, 400, "sample", err.Error())
	default:
		appError(w, err)
	}
}

func (s *Server) trafficRevisions(w http.ResponseWriter, r *http.Request, v session) {
	env := r.URL.Query().Get("environment")
	app := r.URL.Query().Get("app")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	list, err := s.host.Traffic.Revisions(env, app)
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, list)
}

func (s *Server) trafficRollback(w http.ResponseWriter, r *http.Request, v session) {
	var req traffic.RollbackInput
	if !decode(w, r, &req) {
		return
	}
	if v.identity.Role(req.Environment) != "admin" {
		denied(w)
		return
	}
	view, err := s.host.Traffic.Rollback(v.user, req)
	switch {
	case err == nil:
		if req.Action == "apply" {
			s.publishChange([]string{"traffic", "audit"}, req.Environment)
		}
		respond(w, 200, view)
	case errors.Is(err, traffic.ErrPolicy):
		fail(w, 400, "settings", err.Error())
	case errors.Is(err, traffic.ErrRevision):
		fail(w, 409, "revision", err.Error())
	default:
		appError(w, err)
	}
}

// A short stream fits within the management write timeout. Browsers reconnect
// using Last-Event-ID. Revalidate the grant before every subsequent batch.
func (s *Server) trafficEvents(w http.ResponseWriter, r *http.Request, v session) {
	cursor := r.Header.Get("Last-Event-ID")
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	end := time.NewTimer(12 * time.Second)
	defer end.Stop()
	for {
		window := s.host.Traffic.Events(v.identity, cursor)
		if window.Cursor != cursor || window.Reset {
			data, err := json.Marshal(window)
			if err != nil {
				return
			}
			if _, err = fmt.Fprintf(w, "id: %s\nretry: 1000\ndata: %s\n\n", window.Cursor, data); err != nil {
				return
			}
			cursor = window.Cursor
		} else if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
			return
		}
		if http.NewResponseController(w).Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdown:
			return
		case <-end.C:
			return
		case <-tick.C:
			v = s.current(r)
			if v.user == "" {
				return
			}
		}
	}
}

func (s *Server) trafficBans(w http.ResponseWriter, r *http.Request, v session) {
	canManage := v.identity.Global
	for _, role := range v.identity.Roles {
		if role == "admin" {
			canManage = true
		}
	}
	if !canManage {
		denied(w)
		return
	}
	if r.Method == "GET" {
		respond(w, 200, s.host.Traffic.Blocklist(v.identity, time.Now()))
		return
	}
	var req struct {
		Action      string   `json:"action"`
		ID          string   `json:"id"`
		IDs         []string `json:"ids"`
		Environment string   `json:"environment"`
		App         string   `json:"app"`
		RuleID      string   `json:"ruleId"`
		Address     string   `json:"address"`
		Minutes     int      `json:"minutes"`
		Reason      string   `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	now := time.Now()
	action := req.Action
	if action == "" {
		if len(req.IDs) > 0 {
			action = "bulk_unban"
		} else {
			action = "unban"
		}
	}
	switch action {
	case "unban":
		if err := s.host.Traffic.Unban(v.identity, req.ID, now); err != nil {
			appError(w, err)
			return
		}
		w.WriteHeader(204)
	case "bulk_unban":
		removed, err := s.host.Traffic.UnbanMany(v.identity, req.IDs, now)
		switch {
		case err == nil:
			respond(w, 200, map[string]int{"removed": removed})
		case errors.Is(err, traffic.ErrBanForbidden):
			denied(w)
		case errors.Is(err, traffic.ErrBanInput):
			fail(w, 400, "ids", err.Error())
		default:
			appError(w, err)
		}
	case "flush":
		removed, err := s.host.Traffic.FlushBans(v.identity, req.Environment, req.App, req.RuleID, now)
		switch {
		case err == nil:
			respond(w, 200, map[string]int{"removed": removed})
		case errors.Is(err, traffic.ErrBanForbidden):
			denied(w)
		case errors.Is(err, traffic.ErrBanInput):
			fail(w, 400, "scope", err.Error())
		default:
			appError(w, err)
		}
	case "ban":
		ban, err := s.host.Traffic.CreateManualBan(v.identity, req.Environment, req.App, req.Address, req.Minutes, req.Reason, now)
		switch {
		case err == nil:
			respond(w, 200, ban)
		case errors.Is(err, traffic.ErrBanForbidden):
			denied(w)
		case errors.Is(err, traffic.ErrBanInput):
			fail(w, 400, "ban", err.Error())
		default:
			appError(w, err)
		}
	default:
		fail(w, 400, "action", traffic.ErrBanInput.Error())
	}
}

func (s *Server) errorPages(w http.ResponseWriter, r *http.Request, v session) {
	var req traffic.PageInput
	if !decode(w, r, &req) {
		return
	}
	if v.identity.Role(req.Environment) != "admin" {
		denied(w)
		return
	}
	view, err := s.host.Traffic.Pages.Edit(v.user, req)
	switch err {
	case nil:
		if req.Action == "save" {
			s.publishChange([]string{"error-pages", "audit"}, req.Environment)
		}
		respond(w, 200, view)
	case traffic.ErrPage:
		fail(w, 400, "settings", err.Error())
	case traffic.ErrPageRevision:
		fail(w, 409, "revision", err.Error())
	default:
		appError(w, err)
	}
}

func (s *Server) reloadCountries(w http.ResponseWriter, r *http.Request, v session) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	_ = s.host.Traffic.RefreshCountries(r.Context(), v.user)
	respond(w, 200, s.host.Traffic.CountryStatus())
}

func (s *Server) reloadBots(w http.ResponseWriter, r *http.Request, v session) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	_ = s.host.Traffic.RefreshBots(r.Context(), v.user)
	respond(w, 200, s.host.Traffic.BotFeedStatus())
}

func (s *Server) reloadWAFBundle(w http.ResponseWriter, r *http.Request, v session) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	if err := s.host.Traffic.RefreshWAFBundle(r.Context(), v.user); err != nil {
		msg := s.host.Traffic.WAFStatus().Error
		if msg == "" {
			msg = err.Error()
		}
		switch {
		case errors.Is(err, traffic.ErrWAFBundleIncompatible):
			fail(w, 409, "waf_bundle_incompatible", msg)
		case errors.Is(err, traffic.ErrWAFBundleRollback):
			fail(w, 409, "waf_bundle_rollback", msg)
		case errors.Is(err, traffic.ErrWAFBundleSignature),
			errors.Is(err, traffic.ErrWAFBundleSchema),
			errors.Is(err, traffic.ErrWAFBundleRegex):
			fail(w, 422, "waf_bundle", msg)
		case errors.Is(err, traffic.ErrWAFBundleURL),
			errors.Is(err, traffic.ErrWAFBundleKey):
			fail(w, 400, "waf_bundle", msg)
		default:
			fail(w, 502, "waf_bundle", msg)
		}
		return
	}
	respond(w, 200, s.host.Traffic.WAFStatus())
}

func (s *Server) analytics(w http.ResponseWriter, r *http.Request, v session) {
	env := r.URL.Query().Get("environment")
	if env != "" && v.identity.Role(env) == "" {
		denied(w)
		return
	}
	now := time.Now()
	report := s.host.Traffic.Analytics(v.identity, env, now)
	if r.URL.Query().Get("review") == "1" {
		report.Review = s.host.Traffic.Review(v.identity, env, now)
	}
	respond(w, 200, report)
}

func (s *Server) trafficAcknowledgments(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == http.MethodGet {
		canInspect := v.identity.Global
		for _, role := range v.identity.Roles {
			if role == "operator" || role == "admin" {
				canInspect = true
			}
		}
		if !canInspect {
			denied(w)
			return
		}
		respond(w, 200, s.host.Traffic.Acknowledgments(v.identity))
		return
	}
	var req traffic.AckInput
	if !decode(w, r, &req) {
		return
	}
	role := v.identity.Role(req.Environment)
	if role != "operator" && role != "admin" {
		denied(w)
		return
	}
	if req.Action == "clear" {
		err := s.host.Traffic.Unacknowledge(v.user, req)
		switch err {
		case nil:
			s.publishChange([]string{"traffic", "audit"}, req.Environment)
			w.WriteHeader(204)
		case traffic.ErrAck:
			fail(w, 400, "acknowledgment", err.Error())
		default:
			appError(w, err)
		}
		return
	}
	if req.Action != "" && req.Action != "acknowledge" {
		fail(w, 400, "action", traffic.ErrAck.Error())
		return
	}
	ack, err := s.host.Traffic.Acknowledge(v.user, req, time.Now())
	switch err {
	case nil:
		s.publishChange([]string{"traffic", "audit"}, req.Environment)
		respond(w, 200, ack)
	case traffic.ErrAck:
		fail(w, 400, "acknowledgment", err.Error())
	default:
		appError(w, err)
	}
}
