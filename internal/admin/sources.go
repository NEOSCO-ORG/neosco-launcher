package admin

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) sources(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	list, err := s.db.Sources(env)
	if err != nil {
		sourceError(w, err)
		return
	}
	respond(w, 200, list)
}
func (s *Server) saveSource(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	var req struct{ Name, URL, Token, Username, Password string }
	if !decode(w, r, &req) {
		return
	}
	req.URL = strings.TrimRight(req.URL, "/")
	if !envPattern.MatchString(req.Name) || !envPattern.MatchString(env) || req.Token != "" && (req.Password != "" || req.Username != "") {
		fail(w, 400, "source", "Choose a lowercase source key and one credential type.")
		return
	}
	client, err := releases.New(req.URL, req.Token, s.transport)
	if err != nil {
		sourceError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if req.Token == "" {
		req.Token, err = client.Login(ctx, req.Username, req.Password)
		if err != nil {
			sourceError(w, err)
			return
		}
	}
	catalogs, err := client.Discover(ctx)
	// A valid reader may be configured before the first catalog is published.
	if err != nil && err != releases.ErrCatalogMissing && err != releases.ErrCatalogInvalid {
		sourceError(w, err)
		return
	}
	if err = s.db.SetSource(v.user, env, req.Name, req.URL, req.Token); err != nil {
		sourceError(w, err)
		return
	}
	respond(w, 200, catalogs)
}
func (s *Server) browse(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	role := v.identity.Role(env)
	if role != "admin" {
		denied(w)
		return
	}
	src, token, err := s.db.SourceCredential(env, r.PathValue("source"))
	if err != nil {
		sourceError(w, err)
		return
	}
	client, err := releases.New(src.URL, token, s.transport)
	if err != nil {
		sourceError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	repo, ch := r.PathValue("repo"), r.PathValue("channel")
	if repo == "" {
		span := s.observe("release.discovery", env, "")
		catalogs, err := client.Discover(ctx)
		span.End(0, err != nil)
		if err != nil {
			sourceError(w, err)
			return
		}
		respond(w, 200, catalogs)
		return
	}
	span := s.observe("release.index", env, "")
	idx, err := client.Read(ctx, repo, ch)
	span.End(0, err != nil)
	if err == nil {
		err = s.db.Remember(env, src, repo, ch, idx.Sequence, idx.Digest)
	}
	if err != nil {
		sourceError(w, err)
		return
	}
	respond(w, 200, idx)
}
func sourceError(w http.ResponseWriter, err error) {
	switch err {
	case releases.ErrURL:
		fail(w, 400, "url", err.Error())
	case releases.ErrAuth:
		fail(w, 422, "authentication", err.Error())
	case releases.ErrAccess:
		fail(w, 403, "authorization", err.Error())
	case releases.ErrMissing, state.ErrMissing:
		fail(w, 404, "missing", "Release source or metadata missing.")
	case releases.ErrRedirect:
		fail(w, 422, "redirect", err.Error())
	case releases.ErrConnect:
		fail(w, 502, "connect", err.Error())
	case releases.ErrCatalogInvalid, releases.ErrCatalogMissing:
		fail(w, 422, "catalog", err.Error())
	case releases.ErrMetadata:
		fail(w, 422, "metadata", err.Error())
	case state.ErrStale:
		fail(w, 409, "stale", "Index regressed, changed at the same sequence, or credentials changed. Refresh and check the publisher.")
	case state.ErrDuplicate:
		fail(w, 409, "origin", "Use a new name for a different source URL.")
	default:
		fail(w, 500, "state", "Could not access release source settings.")
	}
}
