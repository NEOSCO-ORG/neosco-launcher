package admin

import (
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func denied(w http.ResponseWriter) {
	fail(w, 403, "forbidden", "You do not have access to this operation.")
}

func (s *Server) global(next func(http.ResponseWriter, *http.Request, session)) http.HandlerFunc {
	return s.protect(func(w http.ResponseWriter, r *http.Request, v session) {
		if !v.identity.Global {
			denied(w)
			return
		}
		next(w, r, v)
	})
}

func (s *Server) users(w http.ResponseWriter, r *http.Request, v session) {
	users, err := s.db.Users()
	if err != nil {
		fail(w, 500, "state", "Cannot load users.")
		return
	}
	respond(w, 200, users)
}
func (s *Server) audit(w http.ResponseWriter, r *http.Request, v session) {
	events, err := s.db.Audit()
	if err != nil {
		fail(w, 500, "state", "Cannot load audit.")
		return
	}
	respond(w, 200, events)
}

func (s *Server) configureUser(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		state.Identity
		Create   bool
		Password string
	}
	if !decode(w, r, &req) {
		return
	}
	if !usernamePattern.MatchString(req.Username) || req.Username == v.user || ((req.Create || req.Password != "") && (utf8.RuneCountInString(req.Password) < 12 || len(req.Password) > 512)) {
		fail(w, 400, "user", "Choose a different account with a valid name and a password of at least 12 characters.")
		return
	}
	var credentials *state.Account
	if req.Password != "" {
		salt := make([]byte, 16)
		rand.Read(salt)
		hash, hashErr := s.hashPassword(r.Context(), req.Password, salt)
		if hashErr != nil {
			return
		}
		credentials = &state.Account{Username: req.Username, Salt: salt, Hash: hash}
	}
	// Another administrator may have revoked this session while we waited.
	if !v.relay {
		actor, lookupErr := s.db.LookupIdentity(v.user)
		if lookupErr != nil || actor.Revision != v.identity.Revision || actor.Disabled || !actor.Global {
			denied(w)
			return
		}
	}
	err := s.db.ConfigureUser(v.user, req.Identity, credentials, req.Create)
	switch {
	case errors.Is(err, state.ErrDuplicate):
		fail(w, 409, "duplicate", "Username already in use.")
	case errors.Is(err, state.ErrInvalid), errors.Is(err, state.ErrMissing):
		fail(w, 400, "user", "Check username, environment and role.")
	case err != nil:
		fail(w, 500, "state", "Unable to save user.")
	default:
		w.WriteHeader(204)
	}
}
func (s *Server) renameEnvironment(w http.ResponseWriter, r *http.Request, v session) {
	key := r.PathValue("key")
	if v.identity.Role(key) != "admin" {
		denied(w)
		return
	}
	var req struct {
		Name       string
		Group      *string
		StableOnly *bool
	}
	if !decode(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		fail(w, 400, "name", "Enter a name of up to 80 characters.")
		return
	}
	if req.Group != nil {
		group := strings.TrimSpace(*req.Group)
		if !state.ValidGroup(group) {
			fail(w, 400, "group", "Enter an optional group of up to 40 characters.")
			return
		}
		req.Group = &group
	}
	if (req.StableOnly != nil || req.Group != nil) && !v.identity.Global {
		denied(w)
		return
	}
	err := s.db.EditEnvironment(v.user, key, name, req.StableOnly, req.Group)
	if errors.Is(err, state.ErrInvalid) {
		fail(w, 400, "group", "Enter an optional group of up to 40 characters.")
		return
	}
	if errors.Is(err, state.ErrMissing) {
		fail(w, 404, "environment", "Environment not found.")
		return
	}
	if err != nil {
		fail(w, 500, "state", "Unable to update environment.")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) auditRetention(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "GET" {
		policy, err := s.db.AuditPolicy()
		if err != nil {
			fail(w, 500, "state", "Cannot read audit retention.")
			return
		}
		respond(w, 200, policy)
		return
	}
	var req struct {
		state.AuditPolicy
		Confirm bool
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Valid() || req.Mode != "keep" && !req.Confirm {
		fail(w, 400, "policy", "Choose 1–3650 days and confirm removal of expired events.")
		return
	}
	if err := s.db.SetAuditPolicy(v.user, req.AuditPolicy); err != nil {
		if errors.Is(err, state.ErrInvalid) {
			fail(w, 400, "policy", "Choose 1–3650 days and a supported retention mode.")
			return
		}
		fail(w, 500, "state", "Cannot update audit retention.")
		return
	}
	w.WriteHeader(204)
}
