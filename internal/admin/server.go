// Package admin serves the loopback management API and the embedded console.
package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"net/netip"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/alerts"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/crypto/argon2"
)

const (
	Base     = "/neosco-launcher/"
	api      = Base + "api/v1/"
	lifetime = 12 * time.Hour
)

type session struct {
	seed       []byte
	expires    time.Time
	identity   state.Identity
	user, csrf string
	until      time.Time
	relay      bool
}

type attempts struct {
	failures     int
	blockedUntil time.Time
}

type fleetTransportEntry struct {
	caHash    [32]byte
	base      http.RoundTripper
	transport http.RoundTripper
}

type Server struct {
	telegramReceiver      alerts.Telegram
	started               time.Time
	runtimeJob            sync.Mutex
	applyingUpdate        bool
	updateDispatched      bool
	databaseJobs          sync.Map
	operations            []string
	transport             http.RoundTripper
	fleetTransportsMu     sync.Mutex
	fleetTransports       map[string]fleetTransportEntry
	updateKey             ed25519.PublicKey
	updateExe             string
	updateShutdown        func()
	updateSpawn           func(executable, planPath, logPath string) error
	updateSelfCheck       func(ctx context.Context, staged, version string) error
	updateServiceManager  string
	updateWatchdogSeconds int
	fleetReadyTimeout     time.Duration
	eventWindow           time.Duration
	serviceManager        string
	serviceExe            string
	serviceDataDir        string
	host                  *hosting.Host
	db                    *state.Store
	addr                  string
	version               string
	cookie                string
	routes                *http.ServeMux
	sessionsMu            sync.RWMutex
	attemptsMu            sync.Mutex
	stateMu               sync.Mutex
	hashSem               chan struct{}
	hashFn                func(password string, salt []byte) []byte
	setupCode             string
	localToken            string
	sessions              map[string]session
	links                 map[string]loginLink
	attempts              map[string]*attempts
	onClaim               func()
	events                eventHub
	shutdown              chan struct{}
	shutdownOnce          sync.Once
}

func New(db *state.Store, addr, version, code string, onClaim func(), ui fs.FS) (*Server, error) {
	index, err := fs.ReadFile(ui, "index.html")
	if err != nil || len(index) == 0 {
		return nil, errors.New("embedded UI missing, build the frontend first")
	}
	s := &Server{
		started: time.Now(),
		db:      db, addr: addr, version: version,
		setupCode: code, onClaim: onClaim,
		cookie:   "neosco_" + strings.ReplaceAll(addr, ":", "_"),
		sessions: make(map[string]session), links: make(map[string]loginLink),
		attempts:        make(map[string]*attempts),
		hashSem:         make(chan struct{}, 1),
		fleetTransports: make(map[string]fleetTransportEntry),
		routes:          http.NewServeMux(),
		shutdown:        make(chan struct{}),
	}
	s.routes.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, Base, http.StatusFound) })
	serveIndex := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index))
	}
	s.routes.HandleFunc("GET "+Base+"{rest...}", func(w http.ResponseWriter, r *http.Request) {
		rest := r.PathValue("rest")
		for _, reserved := range []string{"api", "assets", "login", "livez", "readyz", "openapi.json", "favicon.png", "metrics", "status"} {
			if rest == reserved || strings.HasPrefix(rest, reserved+"/") {
				http.NotFound(w, r)
				return
			}
		}
		serveIndex(w, r)
	})
	s.routes.HandleFunc("GET "+Base+"assets/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, Base)
		if !fs.ValidPath(path) {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(ui, path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if path != "assets/licenses.txt" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(data))
	})
	s.routes.HandleFunc("GET "+Base+"favicon.png", func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(ui, "favicon.png")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		http.ServeContent(w, r, "favicon.png", time.Time{}, bytes.NewReader(data))
	})
	s.routes.HandleFunc("GET "+Base+"livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	s.routes.HandleFunc("GET "+Base+"readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.host != nil && s.host.Address == "" {
			fail(w, 503, "listener", "Application listener unavailable.")
			return
		}
		if _, err := s.db.Port(); err != nil {
			fail(w, 503, "state", "State unavailable.")
			return
		}
		respond(w, 200, map[string]string{"status": "ready", "version": s.version})
	})
	s.routes.HandleFunc("GET "+Base+"openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(contract)
	})
	s.routes.HandleFunc("GET "+Base+"login", s.exchangeLogin)
	s.handleAPI("GET "+api+"session", s.sessionInfo)
	s.handleAPI("GET "+api+"events", s.protect(s.launcherEvents))
	s.handleAPI("POST "+api+"setup", s.authenticate)
	s.handleAPI("POST "+api+"login", s.authenticate)
	s.handleAPI("POST "+api+"login-link", s.loginLink)
	s.handleAPI("POST "+api+"totp/{action}", s.protect(s.factor))
	s.handleAPI("POST "+api+"logout", s.protect(s.logout))
	s.handleAPI("GET "+api+"overview", s.protect(s.overview))
	s.registerDatabases()
	s.registerAlerts()
	s.registerFleet()
	sources := api + "environments/{key}/sources"
	s.handleAPI("GET "+sources, s.protect(s.sources))
	s.handleAPI("POST "+sources, s.protect(s.saveSource))
	s.handleAPI("GET "+sources+"/{source}", s.protect(s.browse))
	s.handleAPI("GET "+sources+"/{source}/{repo}/{channel}", s.protect(s.browse))
	s.handleAPI("POST "+api+"environments", s.global(s.createEnvironment))
	s.handleAPI("POST "+api+"environments/{key}/rename", s.protect(s.renameEnvironment))
	s.handleAPI("GET "+api+"users", s.global(s.users))
	s.handleAPI("POST "+api+"users", s.global(s.configureUser))
	s.handleAPI("GET "+api+"audit", s.global(s.audit))
	s.handleAPI("GET "+api+"audit/retention", s.global(s.auditRetention))
	s.handleAPI("POST "+api+"audit/retention", s.global(s.auditRetention))
	s.handleAPI("GET "+api+"status", s.global(s.status))
	s.handleAPI("POST "+api+"status", s.global(s.status))
	s.handleAPI("GET "+api+"logging", s.global(s.launcherLogging))
	s.handleAPI("POST "+api+"logging", s.global(s.launcherLogging))
	s.handleAPI("GET "+api+"access/allowlist", s.global(s.adminAccess))
	s.handleAPI("POST "+api+"access/allowlist", s.global(s.adminAccess))
	s.handleAPI("POST "+api+"access/allowlist/reset", s.resetAdminAccess)
	s.handleAPI("GET "+api+"access/allowlist/recovery", s.previewAdminRecovery)
	s.handleAPI("POST "+api+"access/allowlist/recovery", s.recoverAdminAccess)
	s.handleAPI("GET "+api+"updates", s.global(s.updates))
	s.handleAPI("POST "+api+"updates/configure", s.global(s.configureUpdates))
	s.handleAPI("POST "+api+"updates/check", s.global(s.checkUpdates))
	s.handleAPI("POST "+api+"updates/apply", s.global(s.applyUpdate))
	s.handleAPI("POST "+api+"update-shutdown", s.updateShutdownHandler)
	return s, nil
}

// CloseEvents ends all long-lived event streams before HTTP shutdown so
// connected browsers see a clean response end and shutdown stays bounded.
func (s *Server) CloseEvents() {
	s.shutdownOnce.Do(func() { close(s.shutdown) })
	s.closeFleetTransports()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	remoteHost := r.RemoteAddr
	if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil {
		remoteHost = host
	}
	address, err := netip.ParseAddr(remoteHost)
	path := r.URL.Path
	health := r.Method == http.MethodGet && (path == Base+"livez" || path == Base+"readyz")
	// Health checks must stay reachable even when the admin allowlist is
	// misconfigured; the desktop and update watchdog use readyz.
	localRecovery := address.IsLoopback() &&
		((r.Method == http.MethodPost && (path == api+"access/allowlist/reset" || path == api+"access/allowlist/recovery")) ||
			(r.Method == http.MethodGet && path == api+"access/allowlist/recovery"))
	if localRecovery {
		if !s.localCredentialValid(r) {
			fail(w, 401, "credential", "Use the local launcher credential.")
			return
		}
	}
	allowed := health || localRecovery
	if !allowed {
		allowed = false
		if err == nil {
			allowed, err = s.db.AdminAllows(address)
		}
		if err != nil || !allowed {
			fail(w, 403, "address", "This client address is not allowed for local administration.")
			return
		}
	}
	if r.Host != s.addr {
		w.Header().Add("Vary", "Accept")
		if r.Method == "GET" && !strings.HasPrefix(r.URL.Path, api) && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Console address required</title><h1>Open the launcher’s local address</h1><p>For your protection, the console only accepts its configured host and port.</p><p>Copy the console URL from the launcher startup output, including the port and /neosco-launcher/. For example, use 127.0.0.1 when that is the address shown.</p></html>`)
			return
		}
		fail(w, 403, "host", "Use the local address shown by the launcher.")
		return
	}
	origin := r.Header.Get("Origin")
	if (origin != "" || r.Method == "POST") && origin != "http://"+s.addr {
		fail(w, 403, "origin", "Use the local launcher console.")
		return
	}
	if r.Method == "POST" {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/json" {
			fail(w, 415, "content_type", "Expected a JSON request.")
			return
		}
		limit := int64(8192)
		switch r.URL.Path {
		case api + "error-pages":
			// One template byte can take six bytes in JSON, plus the revision and scope.
			limit = 64 << 10
		case api + "traffic/simulate":
			// Allow a bounded sample body up to inspectionLimit (128 KiB) with JSON escaping, headers, cookies, and draft settings.
			limit = 1 << 20
		case api + "environments/import":
			limit = 1 << 20
		}
		if strings.HasPrefix(r.URL.Path, api+"environments/") && strings.HasSuffix(r.URL.Path, "/apps") {
			// Allow the 64 process variables, including JSON escaping.
			limit = 2 << 20
		}
		if strings.HasPrefix(r.URL.Path, api+"fleet/proxy/") {
			limit = 2 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
	}
	s.routes.ServeHTTP(w, r)
}

func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	respond(w, status, map[string]string{"code": code, "message": msg})
}

func decode(w http.ResponseWriter, r *http.Request, body any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(body) != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "input", "Check the request fields and size.")
		return false
	}
	return true
}

func (s *Server) current(r *http.Request) session {
	if relay, ok := r.Context().Value(relayContextKey{}).(session); ok {
		return relay
	}
	c, err := r.Cookie(s.cookie)
	if err != nil {
		return session{}
	}
	s.sessionsMu.RLock()
	v, ok := s.sessions[c.Value]
	s.sessionsMu.RUnlock()
	if !ok {
		return session{}
	}
	if !time.Now().Before(v.until) {
		s.sessionsMu.Lock()
		if cur, exists := s.sessions[c.Value]; exists && !time.Now().Before(cur.until) {
			delete(s.sessions, c.Value)
		}
		s.sessionsMu.Unlock()
		return session{}
	}
	identity, err := s.db.LookupIdentity(v.user)
	if err != nil || identity.Disabled || identity.Revision != v.identity.Revision {
		s.sessionsMu.Lock()
		if cur, exists := s.sessions[c.Value]; exists && cur.identity.Revision == v.identity.Revision {
			delete(s.sessions, c.Value)
		}
		s.sessionsMu.Unlock()
		return session{}
	}
	v.identity = identity
	return v
}

func (s *Server) protect(next func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := s.current(r)
		if v.user == "" {
			fail(w, 401, "unauthorized", "Sign in to continue.")
			return
		}
		if r.Method == "POST" && !v.relay && !same(r.Header.Get("X-CSRF-Token"), v.csrf) {
			fail(w, 403, "csrf", "Reload the console and try again.")
			return
		}
		next(w, r, v)
	}
}

func same(a, b string) bool { return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) sessionInfo(w http.ResponseWriter, r *http.Request) {
	v := s.current(r)
	s.stateMu.Lock()
	setup := s.setupCode != ""
	s.stateMu.Unlock()
	respond(w, 200, map[string]any{"totp": v.identity.TOTP, "global": v.identity.Global, "roles": v.identity.Roles, "setupRequired": setup, "username": v.user, "csrf": v.csrf, "version": s.version})
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)

func passwordHash(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func (s *Server) hashPassword(ctx context.Context, password string, salt []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.hashSem != nil {
		select {
		case s.hashSem <- struct{}{}:
			defer func() { <-s.hashSem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if s.hashFn != nil {
		return s.hashFn(password, salt), nil
	}
	return passwordHash(password, salt), nil
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password, SetupCode, Code string }
	if !decode(w, r, &req) {
		return
	}
	now := time.Now()
	var account state.Account
	var identity state.Identity
	var err error
	bucket := ":setup"
	if r.URL.Path == api+"login" {
		account, identity, err = s.db.Lookup(req.Username)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			fail(w, 500, "state", "Cannot read the account.")
			return
		}
		// A shared bucket for unknown usernames bounds the map.
		bucket = account.Username
	}
	s.attemptsMu.Lock()
	limiter := s.attempts[bucket]
	if limiter == nil {
		limiter = new(attempts)
		s.attempts[bucket] = limiter
	}
	blockedCopy := *limiter
	blocked := now.Before(blockedCopy.blockedUntil)
	s.attemptsMu.Unlock()
	if blocked {
		blockedCopy.blocked(w, now)
		return
	}
	reject := func() {
		s.db.RecordOutcome("anonymous", "login.rejected", "launcher", state.OutcomeFailure)
		s.attemptsMu.Lock()
		limiter.reject(now)
		s.attemptsMu.Unlock()
		if r.URL.Path == api+"setup" {
			fail(w, 401, "setup_code", "The setup code could not be verified. Copy the current code from the launcher setup screen or run neosco-launcher setup-code.")
			return
		}
		fail(w, 401, "credentials", "Check your credentials and try again.")
	}
	if r.URL.Path == api+"setup" {
		s.stateMu.Lock()
		setupCode := s.setupCode
		s.stateMu.Unlock()
		if setupCode == "" {
			fail(w, 409, "configured", "Setup has already been completed.")
			return
		}
		if !same(req.SetupCode, setupCode) {
			reject()
			return
		}
		if !usernamePattern.MatchString(req.Username) || utf8.RuneCountInString(req.Password) < 12 || len(req.Password) > 512 {
			fail(w, 400, "account", "Use a valid username and a password of at least 12 characters (up to 512 bytes).")
			return
		}
		salt := make([]byte, 16)
		rand.Read(salt)
		hash, hashErr := s.hashPassword(r.Context(), req.Password, salt)
		if hashErr != nil {
			return
		}
		s.stateMu.Lock()
		stillOpen := s.setupCode != ""
		s.stateMu.Unlock()
		if !stillOpen {
			fail(w, 409, "configured", "Setup has already been completed.")
			return
		}
		if err := s.db.Claim(state.Account{Username: req.Username, Salt: salt, Hash: hash}); err != nil {
			if admin, adminErr := s.db.Admin(); (adminErr == nil && admin != nil) || strings.Contains(err.Error(), "setup already completed") {
				s.stateMu.Lock()
				s.setupCode = ""
				s.stateMu.Unlock()
				fail(w, 409, "configured", "Setup has already been completed.")
				return
			}
			fail(w, 500, "setup", "Unable to save the account.")
			return
		}
		s.stateMu.Lock()
		s.setupCode = ""
		s.stateMu.Unlock()
		if onClaim := s.onClaim; onClaim != nil {
			defer onClaim()
		}
	} else {
		derived, hashErr := s.hashPassword(r.Context(), req.Password, account.Salt)
		if hashErr != nil {
			return
		}
		if subtle.ConstantTimeCompare(account.Hash, derived) != 1 || identity.Disabled || err != nil {
			reject()
			return
		}
		if identity.TOTP && s.db.ConsumeFactor(req.Username, req.Code, now, false) != nil {
			reject()
			return
		}
	}
	identity, err = s.db.LookupIdentity(req.Username)
	if err != nil || s.db.Record(req.Username, "login", "launcher") != nil {
		fail(w, 500, "state", "Unable to open session.")
		return
	}
	s.attemptsMu.Lock()
	limiter.failures = 0
	s.attemptsMu.Unlock()
	id := rand.Text()
	csrf := rand.Text()
	s.sessionsMu.Lock()
	for sid, v := range s.sessions {
		if !now.Before(v.until) {
			delete(s.sessions, sid)
		}
	}
	if len(s.sessions) >= 64 {
		var oldest string
		for sid, v := range s.sessions {
			if oldest == "" || v.until.Before(s.sessions[oldest].until) {
				oldest = sid
			}
		}
		delete(s.sessions, oldest)
	}
	s.sessions[id] = session{identity: identity, user: req.Username, csrf: csrf, until: now.Add(lifetime)}
	s.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: id, Path: api, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(lifetime.Seconds())})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, v session) {
	if v.relay {
		denied(w)
		return
	}
	if c, err := r.Cookie(s.cookie); err == nil && c != nil {
		s.sessionsMu.Lock()
		delete(s.sessions, c.Value)
		s.sessionsMu.Unlock()
	}
	s.db.Record(v.user, "logout", "launcher")
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Path: api, MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, v session) {
	items, err := s.db.Environments()
	if err != nil {
		fail(w, 500, "state", "Unable to load environments.")
		return
	}
	directory, err := s.db.AppDirectory(v.identity)
	if err != nil {
		fail(w, 500, "state", "Unable to load application names.")
		return
	}
	type entry struct {
		state.Environment
		Apps []state.AppLabel `json:"apps,omitempty"`
	}
	visible := make([]entry, 0, len(items))
	for _, item := range items {
		if v.identity.Role(item.Key) != "" {
			if s.host != nil {
				for i, app := range directory[item.Key] {
					directory[item.Key][i].Status = s.host.DirectoryStatus(item.Key, app.Key)
				}
			}
			visible = append(visible, entry{Environment: item, Apps: directory[item.Key]})
		}
	}
	publicAddress := ""
	if s.host != nil {
		publicAddress = s.host.Address
	}
	respond(w, 200, map[string]any{"environments": visible, "blockSize": s.db.Ports().Size, "firstPort": s.db.Ports().First, "lastPort": s.db.Ports().Last, "schema": state.SchemaVersion, "address": s.addr, "publicAddress": publicAddress, "version": s.version})
}

var envPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func (s *Server) createEnvironment(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Key, Name, Group string
		StableOnly       bool
	}
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Group = strings.TrimSpace(req.Group)
	if req.Key == "neosco-launcher" || !envPattern.MatchString(req.Key) || req.Name == "" || utf8.RuneCountInString(req.Name) > 80 || !state.ValidGroup(req.Group) {
		fail(w, 400, "environment", "Enter a name, an optional group of up to 40 characters, and a lowercase key starting with a letter.")
		return
	}
	e, err := s.db.AddEnvironment(v.user, state.Environment{Key: req.Key, Name: req.Name, Group: req.Group, StableOnly: req.StableOnly})
	switch {
	case errors.Is(err, state.ErrDuplicate):
		fail(w, 409, "duplicate", "This key is already in use. Choose another.")
	case errors.Is(err, state.ErrNoPorts):
		fail(w, 409, "ports", "No environment port blocks remain.")
	case err != nil:
		fail(w, 500, "state", "Unable to save the environment.")
	default:
		if s.host != nil {
			if err = s.host.RefreshRoutes(); err != nil {
				appError(w, err)
				return
			}
		}
		respond(w, 201, e)
	}
}
