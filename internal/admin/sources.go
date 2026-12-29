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
	var req struct {
		Name, URL, Token, Username, Password, Repository string
		Preferred                                        bool
	}
	if !decode(w, r, &req) {
		return
	}
	req.URL = strings.TrimRight(req.URL, "/")
	if !envPattern.MatchString(req.Name) || !envPattern.MatchString(env) || req.Token != "" && (req.Password != "" || req.Username != "") {
		fail(w, 400, "source", "Choose a lowercase source key and one credential type.")
		return
	}
	if req.Repository != "" && req.Token == "" {
		fail(w, 400, "source", "A direct HTTPS source requires a read token.")
		return
	}
	client, err := releases.Open(req.URL, req.Token, req.Repository, s.transport)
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
	if err != nil && (req.Repository != "" || err != releases.ErrCatalogMissing && err != releases.ErrCatalogInvalid) {
		sourceError(w, err)
		return
	}
	if err = s.db.ConfigureSource(v.user, env, state.Source{Name: req.Name, URL: req.URL, Repository: req.Repository, Preferred: req.Preferred}, req.Token); err != nil {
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
	client, err := releases.Open(src.URL, token, src.Repository, s.transport)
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
	case releases.ErrBlockedHost:
		fail(w, 400, "url", "This installation restricts release source destinations. The host resolves to a restricted network address. Check the launcher host policy before entering credentials again.")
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
