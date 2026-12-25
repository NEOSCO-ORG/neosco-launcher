package admin

import (
	"context"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/fleet"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type relayContextKey struct{}

type relayWriter struct {
	http.ResponseWriter
	status int
}

func (w *relayWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *relayWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}
func (w *relayWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *relayWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return strings.Trim(r.RemoteAddr, "[]")
}

func relayActor(value string) string {
	value = strings.TrimSpace(value)
	if usernamePattern.MatchString(value) {
		return value
	}
	return "hub"
}

// RelayPath validates the API path a hub is allowed to relay. Fleet management
// and proxy routes are always rejected to enforce depth-1 anti-chaining.
func RelayPath(path string) (rest string, allowed, chain bool) {
	if !strings.HasPrefix(path, fleet.API) {
		return "", false, false
	}
	rest = strings.TrimPrefix(path, fleet.API)
	if rest == "" || strings.HasPrefix(rest, "/") || strings.Contains(rest, "//") || strings.Contains(rest, "..") || strings.ContainsAny(rest, "\\\x00\r\n") {
		return rest, false, false
	}
	if rest == "fleet" || strings.HasPrefix(rest, "fleet/") {
		return rest, false, true
	}
	for _, blocked := range []string{"setup", "login", "logout", "login-link", "update-shutdown", "service/stop-all"} {
		if rest == blocked {
			return rest, false, false
		}
	}
	if strings.HasPrefix(rest, "totp/") {
		return rest, false, false
	}
	return rest, true, false
}

func (s *Server) relayIdentity(link state.FleetLink, actor string) (state.Identity, error) {
	username := actor
	if link.Role == "" || link.Role == "admin" {
		return state.Identity{Username: username, Global: true, Roles: map[string]string{}}, nil
	}
	envs, err := s.db.Environments()
	if err != nil {
		return state.Identity{}, err
	}
	roles := make(map[string]string, len(envs))
	for _, env := range envs {
		roles[env.Key] = link.Role
	}
	return state.Identity{Username: username, Roles: roles}, nil
}

const maxRelayAttemptKeys = 512

func (s *Server) relayLimiterLocked(host string, now time.Time) *attempts {
	key := "relay:" + host
	if limiter := s.attempts[key]; limiter != nil {
		return limiter
	}
	relayCount := 0
	for k, v := range s.attempts {
		if !strings.HasPrefix(k, "relay:") {
			continue
		}
		if v.failures == 0 && !now.Before(v.blockedUntil) {
			delete(s.attempts, k)
			continue
		}
		relayCount++
	}
	if relayCount >= maxRelayAttemptKeys {
		key = "relay:overflow"
		if limiter := s.attempts[key]; limiter != nil {
			return limiter
		}
	}
	limiter := new(attempts)
	s.attempts[key] = limiter
	return limiter
}

// RelayHandler is the dedicated authenticated relay surface for linked nodes.
// It serves the regular management API as a relay identity and records every
// action with both a recognizable actor and the originating hub address.
func (s *Server) RelayHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		host := remoteHost(r)
		now := time.Now()
		s.attemptsMu.Lock()
		limiter := s.relayLimiterLocked(host, now)
		blockedCopy := *limiter
		blocked := now.Before(blockedCopy.blockedUntil)
		s.attemptsMu.Unlock()
		if blocked {
			blockedCopy.blocked(w, now)
			return
		}
		token := r.Header.Get(fleet.HeaderKey)
		link, err := s.db.AuthenticateFleetLink(token)
		if err != nil {
			s.attemptsMu.Lock()
			limiter.reject(now)
			s.attemptsMu.Unlock()
			_ = s.db.RecordRelay("relay:unknown@"+host, host, "fleet.relay-rejected", r.Method+" "+r.URL.Path, state.OutcomeFailure)
			fail(w, 401, "credential", "Use an explicit linked-launcher credential.")
			return
		}
		s.attemptsMu.Lock()
		limiter.failures = 0
		s.attemptsMu.Unlock()
		addr, parseErr := netip.ParseAddr(host)
		if parseErr != nil || !s.db.FleetLinkAllows(link, addr) {
			_ = s.db.RecordRelay("relay:unknown@"+host, host, "fleet.relay-denied", r.Method+" "+r.URL.Path, state.OutcomeFailure)
			fail(w, 403, "address", "This hub address is not allowed for the link credential.")
			return
		}
		if depth := strings.TrimSpace(r.Header.Get(fleet.HeaderDepth)); depth != "" && depth != "1" {
			_ = s.db.RecordRelay("relay:chained@"+host, host, "fleet.relay-chain", r.Method+" "+r.URL.Path, state.OutcomeFailure)
			fail(w, 403, "chain", "Relayed requests are limited to one hop.")
			return
		}
		_, allowed, chain := RelayPath(r.URL.Path)
		if chain {
			actor := "relay:chained@" + host
			_ = s.db.RecordRelay(actor, host, "fleet.relay-chain", r.Method+" "+r.URL.Path, state.OutcomeFailure)
			fail(w, 403, "chain", "Relayed requests cannot invoke fleet or relay routes.")
			return
		}
		if !allowed {
			fail(w, 404, "missing", "Unknown management API route.")
			return
		}
		if r.Method == "POST" {
			media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if media != "application/json" {
				fail(w, 415, "content_type", "Expected a JSON request.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		}
		actorName := relayActor(r.Header.Get(fleet.HeaderActor))
		username := "relay:" + actorName + "@" + host
		identity, err := s.relayIdentity(link, username)
		if err != nil {
			fail(w, 500, "state", "Cannot resolve relay permissions.")
			return
		}
		sess := session{identity: identity, user: username, until: time.Now().Add(time.Minute), relay: true}
		req := r.WithContext(context.WithValue(r.Context(), relayContextKey{}, sess))
		recorder := &relayWriter{ResponseWriter: w}
		s.routes.ServeHTTP(recorder, req)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		outcome := state.OutcomeSuccess
		if status >= 400 {
			outcome = state.OutcomeFailure
		}
		_ = s.db.RecordRelay(username, host, "fleet.relay", r.Method+" "+r.URL.Path, outcome)
	})
}
