package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/fleet"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
	"golang.org/x/mod/semver"
)

type fleetUpdateCheck struct {
	Key    string             `json:"key"`
	Name   string             `json:"name"`
	Result update.CheckResult `json:"result"`
}

type fleetUpdateTargetResult struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
	Message string `json:"message,omitempty"`
}

type fleetUpdateSummary struct {
	Version  string                    `json:"version"`
	Results  []fleetUpdateTargetResult `json:"results"`
	Updated  int                       `json:"updated"`
	Failed   int                       `json:"failed"`
	Paused   int                       `json:"paused"`
	Complete bool                      `json:"complete"`
}

const maxFleetFanout = 8

var errNoFleetTargets = errors.New("select at least one linked launcher")

func runFleetWorkers(n int, fn func(i int)) {
	if n <= 0 {
		return
	}
	if n == 1 {
		fn(0)
		return
	}
	workers := min(maxFleetFanout, n)
	jobs := make(chan int, n)
	for i := range n {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for i := range jobs {
				fn(i)
			}
		}()
	}
	wg.Wait()
}

type relayError struct {
	status  int
	message string
}

func (e relayError) Error() string { return e.message }

func (s *Server) registerFleet() {
	s.handleAPI("GET "+api+"fleet/spokes", s.global(s.fleetSpokes))
	s.handleAPI("POST "+api+"fleet/spokes/configure", s.global(s.fleetConfigureSpoke))
	s.handleAPI("POST "+api+"fleet/spokes/remove", s.global(s.fleetRemoveSpoke))
	s.handleAPI("POST "+api+"fleet/spokes/test", s.global(s.fleetTestSpoke))
	s.handleAPI("GET "+api+"fleet/links", s.global(s.fleetLinks))
	s.handleAPI("POST "+api+"fleet/links", s.global(s.fleetLinks))
	s.handleAPI("POST "+api+"fleet/links/rotate", s.global(s.fleetRotateLink))
	s.handleAPI("POST "+api+"fleet/links/revoke", s.global(s.fleetRevokeLink))
	s.handleAPI("GET "+api+"fleet/overview", s.global(s.fleetOverview))
	s.handleAPI("POST "+api+"fleet/updates/check", s.global(s.fleetUpdateCheck))
	s.handleAPI("POST "+api+"fleet/updates/apply", s.global(s.fleetUpdateApply))
	s.handleAPI("GET "+api+"fleet/proxy/{key}/{path...}", s.global(s.fleetProxy))
	s.handleAPI("POST "+api+"fleet/proxy/{key}/{path...}", s.global(s.fleetProxy))
	s.handleAPI("GET "+api+"node-status", s.protect(s.nodeStatus))
}

func closeFleetTransport(rt http.RoundTripper) {
	if tr, ok := rt.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (s *Server) evictFleetTransport(key string) {
	if key == "" {
		return
	}
	s.fleetTransportsMu.Lock()
	entry, ok := s.fleetTransports[key]
	if ok {
		delete(s.fleetTransports, key)
	}
	s.fleetTransportsMu.Unlock()
	if ok {
		closeFleetTransport(entry.transport)
	}
}

func (s *Server) closeFleetTransports() {
	s.fleetTransportsMu.Lock()
	entries := s.fleetTransports
	s.fleetTransports = nil
	s.fleetTransportsMu.Unlock()
	for _, entry := range entries {
		closeFleetTransport(entry.transport)
	}
}

func (s *Server) fleetClient(sp state.FleetSpoke, credential, actor string) (*fleet.Client, error) {
	base := s.transport
	if sp.CAPEM == "" {
		s.evictFleetTransport(sp.Key)
		return fleet.NewClient(sp.URL, credential, actor, base, "")
	}
	if sp.Key == "" {
		return fleet.NewClient(sp.URL, credential, actor, base, sp.CAPEM)
	}
	caHash := sha256.Sum256([]byte(sp.CAPEM))
	s.fleetTransportsMu.Lock()
	if entry, ok := s.fleetTransports[sp.Key]; ok && entry.caHash == caHash && entry.base == base {
		s.fleetTransportsMu.Unlock()
		return fleet.NewClient(sp.URL, credential, actor, entry.transport, "")
	}
	s.fleetTransportsMu.Unlock()

	tr, err := fleet.NewTransport(base, sp.CAPEM)
	if err != nil {
		s.fleetTransportsMu.Lock()
		var evicted http.RoundTripper
		if entry, ok := s.fleetTransports[sp.Key]; ok && (entry.caHash != caHash || entry.base != base) {
			delete(s.fleetTransports, sp.Key)
			evicted = entry.transport
		}
		s.fleetTransportsMu.Unlock()
		closeFleetTransport(evicted)
		return nil, err
	}

	var evicted http.RoundTripper
	s.fleetTransportsMu.Lock()
	if existing, ok := s.fleetTransports[sp.Key]; ok && existing.caHash == caHash && existing.base == base {
		s.fleetTransportsMu.Unlock()
		closeFleetTransport(tr)
		return fleet.NewClient(sp.URL, credential, actor, existing.transport, "")
	} else if ok {
		evicted = existing.transport
	}
	if s.fleetTransports == nil {
		s.fleetTransports = make(map[string]fleetTransportEntry)
	}
	s.fleetTransports[sp.Key] = fleetTransportEntry{
		caHash:    caHash,
		base:      base,
		transport: tr,
	}
	s.fleetTransportsMu.Unlock()
	closeFleetTransport(evicted)
	return fleet.NewClient(sp.URL, credential, actor, tr, "")
}

func fleetCallMessage(err error) string {
	if err == nil {
		return ""
	}
	var relayed relayError
	if errors.As(err, &relayed) {
		if relayed.status >= 300 && relayed.status < 400 {
			return "linked launcher redirects are disabled"
		}
		msg := strings.TrimSpace(relayed.message)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if msg != "" {
			return msg
		}
		return fmt.Sprintf("linked launcher returned status %d", relayed.status)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "linked launcher did not respond in time"
	}
	if errors.Is(err, context.Canceled) {
		return "request cancelled"
	}
	return fleet.StatusErrorMessage(err)
}

func relayCall(ctx context.Context, client *fleet.Client, method, path string, input, out any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := client.Request(ctx, method, path, body)
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 512<<10))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		msg := problem.Message
		if msg == "" {
			if res.StatusCode >= 300 && res.StatusCode < 400 {
				msg = "linked launcher redirects are disabled"
			} else {
				msg = fmt.Sprintf("linked launcher returned status %d", res.StatusCode)
			}
		}
		return relayError{status: res.StatusCode, message: msg}
	}
	if out != nil {
		if err = json.Unmarshal(data, out); err != nil {
			return errors.New("invalid linked launcher response")
		}
	}
	return nil
}

func (s *Server) fleetSpokeStatus(ctx context.Context, actor string, sp state.FleetSpoke, credential string) fleet.SpokeStatus {
	status := fleet.SpokeStatus{Key: sp.Key, Name: sp.Name, URL: sp.URL, CheckedAt: time.Now().Unix()}
	client, err := s.fleetClient(sp, credential, actor)
	if err != nil {
		status.Error = fleet.StatusErrorMessage(err)
		return status
	}
	node, err := client.Status(ctx)
	if err != nil {
		status.Error = fleet.StatusErrorMessage(err)
		return status
	}
	status.Online = true
	status.Status = &node
	return status
}

func (s *Server) fleetSpokes(w http.ResponseWriter, r *http.Request, v session) {
	spokes, err := s.db.FleetSpokes()
	if err != nil {
		fail(w, 500, "state", "Cannot read linked launcher settings.")
		return
	}
	respond(w, 200, spokes)
}

func (s *Server) fleetConfigureSpoke(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		URL        string `json:"url"`
		Credential string `json:"credential"`
		AllowHTTP  bool   `json:"allowHttp"`
		CAPEM      string `json:"caPem"`
		Create     bool   `json:"create"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !envPattern.MatchString(req.Key) || req.Key == "neosco-launcher" {
		fail(w, 400, "key", "Choose a lowercase launcher key starting with a letter.")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || !state.ValidDisplayName(name) {
		fail(w, 400, "name", "Enter a display name of up to 80 characters.")
		return
	}
	normalized, err := fleet.ValidateURL(req.URL, req.AllowHTTP)
	if err != nil {
		fail(w, 400, "url", err.Error())
		return
	}
	if err = fleet.ValidateCA(req.CAPEM); err != nil {
		fail(w, 400, "ca", "Provide one or more valid PEM certificates, or leave the custom CA empty.")
		return
	}
	if req.Create && strings.TrimSpace(req.Credential) == "" {
		fail(w, 400, "credential", "Enter the explicit link credential issued by the linked launcher.")
		return
	}
	if len(req.Credential) > 512 || strings.ContainsAny(req.Credential, "\x00\r\n") {
		fail(w, 400, "credential", "Check the link credential.")
		return
	}
	sp := state.FleetSpoke{Key: req.Key, Name: name, URL: normalized, AllowHTTP: req.AllowHTTP, CAPEM: req.CAPEM}
	if err = s.db.SetFleetSpoke(v.user, sp, req.Credential, req.Create); err != nil {
		switch {
		case errors.Is(err, state.ErrDuplicate):
			fail(w, 409, "duplicate", "This launcher key is already in use.")
		case errors.Is(err, state.ErrMissing):
			fail(w, 404, "missing", "Linked launcher not found.")
		case errors.Is(err, state.ErrInvalid):
			fail(w, 400, "settings", "Check the launcher key, display name, URL and credential.")
		default:
			fail(w, 500, "state", "Cannot save linked launcher settings.")
		}
		return
	}
	s.evictFleetTransport(sp.Key)
	w.WriteHeader(204)
}

func (s *Server) fleetRemoveSpoke(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.db.DeleteFleetSpoke(v.user, req.Key); err != nil {
		if errors.Is(err, state.ErrMissing) {
			fail(w, 404, "missing", "Linked launcher not found.")
			return
		}
		fail(w, 500, "state", "Cannot remove linked launcher settings.")
		return
	}
	s.evictFleetTransport(req.Key)
	w.WriteHeader(204)
}

func (s *Server) fleetTestSpoke(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	sp, credential, err := s.db.FleetSpoke(req.Key)
	if errors.Is(err, state.ErrMissing) {
		fail(w, 404, "missing", "Linked launcher not found.")
		return
	}
	if err != nil {
		fail(w, 500, "state", "Cannot read linked launcher settings.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	respond(w, 200, s.fleetSpokeStatus(ctx, v.user, sp, credential))
}

func (s *Server) fleetLinks(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		links, err := s.db.FleetLinks()
		if err != nil {
			fail(w, 500, "state", "Cannot read inbound link credentials.")
			return
		}
		respond(w, 200, links)
		return
	}
	var req struct {
		Name    string   `json:"name"`
		Role    string   `json:"role"`
		IPAllow []string `json:"ipAllow"`
	}
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Role) == "" {
		req.Role = "admin"
	}
	link, token, err := s.db.CreateFleetLink(v.user, req.Name, req.Role, req.IPAllow)
	if err != nil {
		switch {
		case errors.Is(err, state.ErrDuplicate):
			fail(w, 409, "duplicate", "A link credential with this name already exists.")
		case errors.Is(err, state.ErrInvalid):
			fail(w, 400, "settings", "Enter a name of up to 60 characters, a viewer/operator/admin role, and an optional 1–64 entry IP allowlist.")
		default:
			fail(w, 500, "state", "Cannot create the link credential.")
		}
		return
	}
	respond(w, 201, map[string]any{"link": link, "token": token})
}

func (s *Server) fleetRotateLink(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	link, token, err := s.db.RotateFleetLink(v.user, req.ID)
	if errors.Is(err, state.ErrMissing) {
		fail(w, 404, "missing", "Link credential not found.")
		return
	}
	if err != nil {
		fail(w, 500, "state", "Cannot rotate the link credential.")
		return
	}
	respond(w, 200, map[string]any{"link": link, "token": token})
}

func (s *Server) fleetRevokeLink(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.db.RevokeFleetLink(v.user, req.ID); err != nil {
		if errors.Is(err, state.ErrMissing) {
			fail(w, 404, "missing", "Link credential not found.")
			return
		}
		fail(w, 500, "state", "Cannot revoke the link credential.")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) fleetOverview(w http.ResponseWriter, r *http.Request, v session) {
	spokes, err := s.db.FleetSpokesWithCredentials(nil)
	if err != nil {
		fail(w, 500, "state", "Cannot read linked launcher settings.")
		return
	}
	targets := make([]state.FleetSpokeCredential, 0, len(spokes))
	for _, item := range spokes {
		if !item.ValidCredential {
			continue
		}
		targets = append(targets, item)
	}
	results := make([]fleet.SpokeStatus, len(targets))
	runFleetWorkers(len(targets), func(i int) {
		t := targets[i]
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		results[i] = s.fleetSpokeStatus(ctx, v.user, t.Spoke, t.Credential)
	})
	respond(w, 200, results)
}

func (s *Server) nodeStatusData(ctx context.Context) (fleet.NodeStatus, error) {
	envs, err := s.db.Environments()
	if err != nil {
		return fleet.NodeStatus{}, err
	}
	apps, err := s.db.Applications("")
	if err != nil {
		return fleet.NodeStatus{}, err
	}
	status := fleet.NodeStatus{
		Version:      s.version,
		Schema:       state.SchemaVersion,
		Health:       "ready",
		Environments: len(envs),
		Applications: len(apps),
		CheckedAt:    time.Now().Unix(),
	}
	for _, env := range envs {
		if env.Paused {
			status.PausedEnvironments++
		}
	}
	var active []state.Application
	for _, a := range apps {
		if a.Maintenance {
			status.Maintenance++
		}
		if a.Active == nil || a.Stopping {
			continue
		}
		if s.host == nil {
			status.Running++
		} else {
			active = append(active, a)
		}
	}
	if len(active) > 0 {
		health := s.host.HealthyBatch(ctx, active)
		for _, a := range active {
			if health[a.Prefix()] {
				status.Running++
			} else {
				status.Unhealthy++
			}
		}
	}
	if incidents, err := s.db.Incidents(state.Identity{Global: true}); err == nil {
		for _, incident := range incidents {
			if incident.Resolved != 0 {
				continue
			}
			status.Incidents++
			if incident.Critical {
				status.Health = "degraded"
			}
		}
	}
	if status.Unhealthy > 0 {
		status.Health = "degraded"
	}
	return status, nil
}

func (s *Server) nodeStatus(w http.ResponseWriter, r *http.Request, v session) {
	if !v.relay && !v.identity.Global {
		denied(w)
		return
	}
	status, err := s.nodeStatusData(r.Context())
	if err != nil {
		fail(w, 500, "state", "Cannot read node status.")
		return
	}
	respond(w, 200, status)
}

func validProxyPath(path string) (allowed, chain bool) {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\\x00\r\n") || strings.Contains(path, "..") || strings.Contains(path, "//") {
		return false, false
	}
	first, _, _ := strings.Cut(path, "/")
	if first == "fleet" {
		return false, true
	}
	for _, blocked := range []string{"setup", "login", "logout", "login-link", "update-shutdown", "service/stop-all"} {
		if path == blocked {
			return false, false
		}
	}
	if strings.HasPrefix(path, "totp/") {
		return false, false
	}
	return true, false
}

func (s *Server) fleetProxy(w http.ResponseWriter, r *http.Request, v session) {
	key := r.PathValue("key")
	path := r.PathValue("path")
	if allowed, chain := validProxyPath(path); !allowed {
		if chain {
			fail(w, 403, "chain", "Relayed requests cannot invoke fleet or relay routes.")
		} else {
			fail(w, 400, "path", "Choose a management API path to relay.")
		}
		return
	}
	sp, credential, err := s.db.FleetSpoke(key)
	if errors.Is(err, state.ErrMissing) {
		fail(w, 404, "missing", "Linked launcher not found.")
		return
	}
	if err != nil {
		fail(w, 500, "state", "Cannot read linked launcher settings.")
		return
	}
	client, err := s.fleetClient(sp, credential, v.user)
	if err != nil {
		fail(w, 422, "settings", fleet.StatusErrorMessage(err))
		return
	}
	proxyCtx, cancelProxy := context.WithCancel(r.Context())
	defer cancelProxy()
	go func() {
		select {
		case <-s.shutdown:
			cancelProxy()
		case <-proxyCtx.Done():
		}
	}()
	var body io.Reader
	if r.Method == "POST" {
		body = r.Body
	}
	req, err := client.Request(proxyCtx, r.Method, path, body)
	if err != nil {
		fail(w, 400, "path", "Choose a management API path to relay.")
		return
	}
	req.URL.RawQuery = r.URL.RawQuery
	if r.Method == "POST" {
		req.Header.Set("Content-Type", "application/json")
	}
	if accept := r.Header.Get("Accept"); accept != "" && len(accept) <= 128 && !strings.ContainsAny(accept, "\r\n") {
		req.Header.Set("Accept", accept)
	}
	if cursor := r.Header.Get("Last-Event-ID"); cursor != "" && len(cursor) <= 512 && !strings.ContainsAny(cursor, "\r\n") {
		req.Header.Set("Last-Event-ID", cursor)
	}
	res, err := client.HTTP.Do(req)
	if err != nil {
		_ = s.db.RecordOutcome(v.user, "fleet.proxy", key, state.OutcomeFailure)
		fail(w, 502, "relay", "Could not reach the linked launcher.")
		return
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		_ = s.db.RecordOutcome(v.user, "fleet.proxy", key, state.OutcomeFailure)
		fail(w, 502, "redirect", "Linked launcher redirects are disabled.")
		return
	}
	if res.StatusCode == http.StatusUnauthorized {
		io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		_ = s.db.RecordOutcome(v.user, "fleet.proxy", key, state.OutcomeFailure)
		fail(w, 502, "relay", "Linked launcher rejected the relay credential.")
		return
	}
	for _, name := range []string{"Content-Type", "Cache-Control", "Retry-After", "X-Accel-Buffering", "Content-Disposition"} {
		if values := res.Header.Values(name); len(values) > 0 {
			w.Header()[name] = append([]string(nil), values...)
		}
	}
	outcome := state.OutcomeSuccess
	if res.StatusCode >= 400 {
		outcome = state.OutcomeFailure
	}
	defer func() { _ = s.db.RecordOutcome(v.user, "fleet.proxy", key, outcome) }()
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Time{})
	w.WriteHeader(res.StatusCode)
	buffer := make([]byte, 32<<10)
	for {
		n, readErr := res.Body.Read(buffer)
		if n > 0 {
			if _, writeErr := w.Write(buffer[:n]); writeErr != nil {
				outcome = state.OutcomeFailure
				return
			}
			_ = controller.Flush()
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				outcome = state.OutcomeFailure
			}
			return
		}
	}
}

type fleetTarget struct {
	sp         state.FleetSpoke
	credential string
}

func (s *Server) fleetTargets(keys []string) ([]fleetTarget, error) {
	if len(keys) == 0 {
		spokes, err := s.db.FleetSpokesWithCredentials(nil)
		if err != nil {
			return nil, err
		}
		if len(spokes) == 0 {
			return nil, errNoFleetTargets
		}
		targets := make([]fleetTarget, 0, len(spokes))
		for _, item := range spokes {
			if !item.ValidCredential {
				return nil, state.ErrMissing
			}
			targets = append(targets, fleetTarget{sp: item.Spoke, credential: item.Credential})
		}
		return targets, nil
	}
	if len(keys) > 100 {
		return nil, state.ErrInvalid
	}
	seen := make(map[string]bool, len(keys))
	for _, key := range keys {
		if seen[key] || !envPattern.MatchString(key) {
			return nil, state.ErrInvalid
		}
		seen[key] = true
	}
	spokes, err := s.db.FleetSpokesWithCredentials(keys)
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]state.FleetSpokeCredential, len(spokes))
	for _, item := range spokes {
		byKey[item.Spoke.Key] = item
	}
	targets := make([]fleetTarget, 0, len(keys))
	for _, key := range keys {
		item, ok := byKey[key]
		if !ok || !item.ValidCredential {
			return nil, state.ErrMissing
		}
		targets = append(targets, fleetTarget{sp: item.Spoke, credential: item.Credential})
	}
	return targets, nil
}

func (s *Server) fleetUpdateCheck(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Keys []string `json:"keys"`
	}
	if !decode(w, r, &req) {
		return
	}
	targets, err := s.fleetTargets(req.Keys)
	if err != nil {
		switch {
		case errors.Is(err, errNoFleetTargets), errors.Is(err, state.ErrInvalid):
			fail(w, 400, "targets", "Select at least one valid linked launcher.")
		case errors.Is(err, state.ErrMissing):
			fail(w, 404, "missing", "Linked launcher not found.")
		default:
			fail(w, 500, "state", "Cannot read linked launcher settings.")
		}
		return
	}
	results := make([]fleetUpdateCheck, len(targets))
	runFleetWorkers(len(targets), func(i int) {
		t := targets[i]
		row := fleetUpdateCheck{Key: t.sp.Key, Name: t.sp.Name}
		client, err := s.fleetClient(t.sp, t.credential, v.user)
		if err != nil {
			row.Result.Error = fleetCallMessage(err)
			results[i] = row
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		err = relayCall(ctx, client, "POST", "updates/check", struct{}{}, &row.Result)
		if err != nil {
			row.Result.Error = fleetCallMessage(err)
		}
		results[i] = row
	})
	respond(w, 200, results)
}

func (s *Server) fleetUpdateCheckTarget(ctx context.Context, t fleetTarget, actor string) (update.CheckResult, error) {
	var check update.CheckResult
	client, err := s.fleetClient(t.sp, t.credential, actor)
	if err != nil {
		return check, errors.New(fleetCallMessage(err))
	}
	callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err = relayCall(callCtx, client, "POST", "updates/check", struct{}{}, &check); err != nil {
		return check, errors.New(fleetCallMessage(err))
	}
	return check, nil
}

func (s *Server) fleetUpdateApplyTarget(ctx context.Context, t fleetTarget, actor, version, sha string) error {
	client, err := s.fleetClient(t.sp, t.credential, actor)
	if err != nil {
		return errors.New(fleetCallMessage(err))
	}
	callCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	if err = relayCall(callCtx, client, "POST", "updates/apply", map[string]any{
		"version": version,
		"sha256":  sha,
		"confirm": true,
	}, nil); err != nil {
		return errors.New(fleetCallMessage(err))
	}
	return nil
}

func (s *Server) fleetNodeStatus(ctx context.Context, t fleetTarget, actor string) (fleet.NodeStatus, error) {
	client, err := s.fleetClient(t.sp, t.credential, actor)
	if err != nil {
		return fleet.NodeStatus{}, err
	}
	return client.Status(ctx)
}

func (s *Server) fleetWaitReady(ctx context.Context, t fleetTarget, actor, version string) error {
	timeout := s.fleetReadyTimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		status, err := s.fleetNodeStatus(callCtx, t, actor)
		cancel()
		if err == nil && update.VersionMatches(status.Version, version) && status.Health == "ready" {
			return nil
		}
		if err != nil {
			last = fleetCallMessage(err)
		} else {
			last = fmt.Sprintf("linked launcher reports version %s, health %s", status.Version, status.Health)
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
			return errors.New("request cancelled before linked launcher readiness")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if last == "" {
		last = "no ready status received"
	}
	return fmt.Errorf("readiness was not confirmed for version %s: %s", version, last)
}

func (s *Server) fleetUpdateApply(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Keys        []string          `json:"keys"`
		Version     string            `json:"version"`
		SHA256ByKey map[string]string `json:"sha256ByKey"`
		Confirm     bool              `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 400, "confirmation", "Confirm that linked launchers will verify and restart to install this version.")
		return
	}
	version := strings.TrimSpace(req.Version)
	if version == "" || strings.HasPrefix(version, "v") || !semver.IsValid("v"+version) {
		fail(w, 400, "version", "Enter a launcher version without a leading v.")
		return
	}
	targets, err := s.fleetTargets(req.Keys)
	if err != nil {
		switch {
		case errors.Is(err, errNoFleetTargets), errors.Is(err, state.ErrInvalid):
			fail(w, 400, "targets", "Select at least one valid linked launcher.")
		case errors.Is(err, state.ErrMissing):
			fail(w, 404, "missing", "Linked launcher not found.")
		default:
			fail(w, 500, "state", "Cannot read linked launcher settings.")
		}
		return
	}
	// Version-only clients retain the original API. A reviewed batch must
	// pin every selected target before the first spoke can be restarted.
	if req.SHA256ByKey != nil {
		for _, target := range targets {
			if len(req.SHA256ByKey) != len(targets) || !update.ValidDigest(req.SHA256ByKey[target.sp.Key]) {
				fail(w, 400, "digests", "Supply a reviewed SHA-256 for each selected launcher.")
				return
			}
		}
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Duration(len(targets)) * 5 * time.Minute))
	summary := fleetUpdateSummary{Version: version, Results: make([]fleetUpdateTargetResult, len(targets))}
	failed := false
	for i, t := range targets {
		result := fleetUpdateTargetResult{Key: t.sp.Key, Name: t.sp.Name, Version: version}
		if failed {
			result.Status = "paused"
			result.Message = "Paused after an earlier linked launcher failed; run a new explicit update to retry remaining targets."
			summary.Paused++
			summary.Results[i] = result
			continue
		}
		check, err := s.fleetUpdateCheckTarget(r.Context(), t, v.user)
		if err != nil {
			result.Status, result.Message, failed = "failed", err.Error(), true
		} else if check.Error != "" {
			result.Status, result.Message, failed = "failed", check.Error, true
		} else if !check.Available || check.Version != version || !update.ValidDigest(check.SHA256) {
			result.Status = "failed"
			result.Message = fmt.Sprintf("Version %s is not available on this linked launcher.", version)
			failed = true
		} else if req.SHA256ByKey != nil && check.SHA256 != req.SHA256ByKey[t.sp.Key] {
			result.Status, result.Message, failed = "failed", "The build changed since review. Check update metadata again.", true
		} else if err = s.fleetUpdateApplyTarget(r.Context(), t, v.user, check.Version, check.SHA256); err != nil {
			result.Status, result.Message, failed = "failed", err.Error(), true
		} else if err = s.fleetWaitReady(r.Context(), t, v.user, version); err != nil {
			result.Status, result.Message, failed = "failed", err.Error(), true
		} else {
			result.Status = "updated"
			summary.Updated++
		}
		if result.Status == "failed" {
			summary.Failed++
		}
		summary.Results[i] = result
	}
	summary.Complete = summary.Failed == 0 && summary.Paused == 0
	outcome := state.OutcomeSuccess
	if summary.Failed > 0 {
		outcome = state.OutcomeFailure
	}
	_ = s.db.RecordOutcome(v.user, "fleet.update", version, outcome)
	respond(w, 200, summary)
}

func (s *Server) fleetChecks(ctx context.Context, actor string) []diagnostic {
	spokes, err := s.db.FleetSpokesWithCredentials(nil)
	if err != nil {
		return []diagnostic{inventoryFailure("Linked launchers")}
	}
	checks := make([]diagnostic, len(spokes))
	runFleetWorkers(len(spokes), func(idx int) {
		item := spokes[idx]
		name := "Linked launcher · " + item.Spoke.Name
		if !item.ValidCredential {
			checks[idx] = check(name, false, "", "Check the linked launcher URL, relay listener TLS certificate, credential and IP allowlist.")
			return
		}
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		status := s.fleetSpokeStatus(callCtx, actor, item.Spoke, item.Credential)
		cancel()
		if status.Online && status.Status != nil {
			ok := status.Status.Health == "ready"
			detail := fmt.Sprintf("Online · version %s · %d applications · %d environments.", status.Status.Version, status.Status.Applications, status.Status.Environments)
			checks[idx] = check(name, ok, detail, "Inspect the linked launcher status and health before retrying.")
		} else {
			checks[idx] = check(name, false, "", "Check the linked launcher URL, relay listener TLS certificate, credential and IP allowlist.")
		}
	})
	return checks
}
