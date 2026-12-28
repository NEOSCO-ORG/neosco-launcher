package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"net/http"
	"net/url"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type loginLink struct {
	user  string
	until time.Time
}

const loginLinkLifetime = 60 * time.Second

// WithLocalToken installs the owner-only credential from runtime discovery.
func (s *Server) WithLocalToken(token string) *Server {
	s.stateMu.Lock()
	s.localToken = token
	s.stateMu.Unlock()
	return s
}

func (s *Server) loginLink(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	s.attemptsMu.Lock()
	limiter := s.attempts[":local"]
	if limiter == nil {
		limiter = new(attempts)
		s.attempts[":local"] = limiter
	}
	blockedCopy := *limiter
	blocked := now.Before(blockedCopy.blockedUntil)
	s.attemptsMu.Unlock()
	if blocked {
		blockedCopy.blocked(w, now)
		return
	}
	s.stateMu.Lock()
	localToken := s.localToken
	s.stateMu.Unlock()
	provided := r.Header.Get("X-Neosco-Local-Token")
	if localToken == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(localToken)) != 1 {
		s.attemptsMu.Lock()
		limiter.reject(now)
		s.attemptsMu.Unlock()
		s.db.RecordOutcome("anonymous", "login-link.rejected", "launcher", state.OutcomeFailure)
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	var body struct{}
	if !decode(w, r, &body) {
		return
	}
	account, err := s.db.Admin()
	if err != nil {
		fail(w, 500, "state", "Cannot read the administrator account.")
		return
	}
	if account == nil {
		fail(w, 409, "setup", "Complete launcher setup first.")
		return
	}
	token := rand.Text() + rand.Text()
	until := now.Add(loginLinkLifetime)
	s.stateMu.Lock()
	for id, link := range s.links {
		if !now.Before(link.until) {
			delete(s.links, id)
		}
	}
	if len(s.links) >= 64 {
		s.stateMu.Unlock()
		fail(w, 429, "busy", "Too many pending sign-in links. Try again shortly.")
		return
	}
	s.links[token] = loginLink{user: account.Username, until: until}
	addr := s.addr
	s.stateMu.Unlock()
	s.attemptsMu.Lock()
	limiter.failures = 0
	s.attemptsMu.Unlock()
	link := "http://" + addr + Base + "login?token=" + url.QueryEscape(token)
	respond(w, 200, map[string]any{"url": link, "expires": until.Unix()})
}

func (s *Server) exchangeLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := r.URL.Query().Get("token")
	now := time.Now()
	s.stateMu.Lock()
	link, ok := s.links[token]
	if token != "" {
		delete(s.links, token)
	}
	s.stateMu.Unlock()
	if token == "" || !ok || !now.Before(link.until) {
		fail(w, 401, "link", "This sign-in link is invalid or expired.")
		return
	}
	identity, err := s.db.LookupIdentity(link.user)
	if err != nil || !identity.Global || identity.Disabled {
		fail(w, 401, "link", "This sign-in link is invalid or expired.")
		return
	}
	id := rand.Text()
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
	s.sessions[id] = session{identity: identity, user: link.user, csrf: rand.Text(), until: now.Add(lifetime)}
	s.sessionsMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: id, Path: api, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(lifetime.Seconds())})
	w.Header().Set("Location", Base)
	w.WriteHeader(http.StatusSeeOther)
}
