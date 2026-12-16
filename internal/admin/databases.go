package admin

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/database"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) registerDatabases() {
	path := api + "environments/{key}/databases"
	s.handleAPI("GET "+path+"/{database}/schedule", s.protect(s.schedule))
	s.handleAPI("POST "+path+"/{database}/schedule", s.protect(s.schedule))
	s.handleAPI("GET "+path+"/{database}/backups", s.protect(s.backups))
	s.handleAPI("GET "+path, s.protect(s.listDatabases))
	s.handleAPI("POST "+path, s.global(s.saveDatabase))
	s.handleAPI("POST "+path+"/{database}/delete", s.protect(s.deleteDatabase))
	s.handleAPI("POST "+path+"/{database}/{operation}", s.protect(s.useDatabase))
}

func (s *Server) deleteDatabase(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	var req struct{ Confirm bool }
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		fail(w, 409, "confirmation", "Confirm that the database profile, history and launcher-managed files will be removed.")
		return
	}
	key := r.PathValue("database")
	release := s.reserveDB(w, env, key)
	if release == nil {
		return
	}
	defer release()
	if err := s.db.DeleteDatabase(v.user, env, key); err != nil {
		appError(w, err)
		return
	}
	if err := s.db.RemoveDatabaseFiles(env, key); err != nil {
		s.db.RecordOutcome(v.user, "database.delete-files.failed", env+"/"+key, state.OutcomeFailure)
		fail(w, 500, "state", "Database profile deleted, but launcher-managed files could not be removed.")
		return
	}
	w.WriteHeader(204)
}
func (s *Server) listDatabases(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	if v.identity.Role(env) != "admin" && v.identity.Role(env) != "operator" {
		denied(w)
		return
	}
	items, err := s.db.Databases(env)
	if err != nil {
		appError(w, err)
		return
	}
	if v.identity.Role(env) == "operator" {
		for i, d := range items {
			items[i] = state.Database{Engine: d.Engine, Key: d.Key}
		}
	}
	respond(w, 200, items)
}
func (s *Server) saveDatabase(w http.ResponseWriter, r *http.Request, v session) {
	env := r.PathValue("key")
	var req struct {
		Profile  state.Database
		Password string
		Create   bool
	}
	if !decode(w, r, &req) {
		return
	}
	d := req.Profile
	if !envPattern.MatchString(env) || !envPattern.MatchString(d.Key) {
		databaseError(w, state.ErrInvalid)
		return
	}
	release := s.reserveDB(w, env, d.Key)
	if release == nil {
		return
	}
	defer release()
	if !req.Create {
		existing, secret, err := s.db.DatabaseCredential(env, d.Key)
		if err != nil {
			appError(w, err)
			return
		}
		if existing.Engine != d.Engine {
			databaseError(w, state.ErrInvalid)
			return
		}
		if req.Password == "" {
			// A saved password never follows a change of connection destination or security mode.
			if d != existing {
				fail(w, 400, "credential", "Enter the password again when changing connection settings.")
				return
			}
			req.Password = secret
		}
	}
	t := database.Target{Profile: d, Path: s.db.DatabasePath(env, d.Key), Password: req.Password}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if err := t.Check(ctx, req.Create); err != nil {
		databaseError(w, err)
		return
	}
	if err := s.db.SaveDatabase(v.user, env, d, req.Password, req.Create); err != nil {
		if req.Create && d.Engine == "sqlite" {
			os.Remove(t.Path)
		}
		databaseError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) useDatabase(w http.ResponseWriter, r *http.Request, v session) {
	env, key, op := r.PathValue("key"), r.PathValue("database"), r.PathValue("operation")
	if op == "backup" || op == "restore" {
		s.backups(w, r, v)
		return
	}
	if v.identity.Role(env) != "admin" {
		denied(w)
		return
	}
	var q database.Query
	action := "database." + op
	switch op {
	case "query":
		if !decode(w, r, &q) {
			return
		}
		if q.Write {
			action = "database.write"
		}
	case "check", "schema":
		if !decode(w, r, &struct{}{}) {
			return
		}
	default:
		appError(w, state.ErrMissing)
		return
	}
	release := s.reserveDB(w, env, key)
	if release == nil {
		return
	}
	defer release()
	d, password, err := s.db.DatabaseCredential(env, key)
	if err != nil {
		appError(w, err)
		return
	}
	t := database.Target{Profile: d, Path: s.db.DatabasePath(env, key), Password: password}
	if err = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(130 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		databaseError(w, database.ErrConnect)
		return
	}
	if err = s.db.Record(v.user, action, env+"/"+key); err != nil {
		appError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 125*time.Second)
	defer cancel()
	var result database.Result
	span := s.observe("database."+op, env, "")
	switch op {
	case "query":
		result, err = t.Run(ctx, q)
	case "schema":
		result, err = t.Schema(ctx)
	case "check":
		err = t.Check(ctx, false)
	}
	span.End(0, err != nil)
	if err != nil {
		s.db.RecordOutcome(v.user, action+".failed", env+"/"+key, state.OutcomeFailure)
		databaseError(w, err)
		return
	}
	if op == "check" {
		w.WriteHeader(204)
		return
	}
	respond(w, 200, result)
}

func databaseError(w http.ResponseWriter, err error) {
	if _, ok := err.(database.ToolError); ok {
		fail(w, 422, "tool", err.Error())
		return
	}
	switch err {
	case database.ErrReadOnly:
		fail(w, 400, "read_only", err.Error())
	case database.ErrNative, database.ErrDestination, database.ErrNetwork, database.ErrAuth, database.ErrTLS:
		fail(w, 422, "database", err.Error())
	case context.Canceled, context.DeadlineExceeded:
		fail(w, 408, "cancelled", "The query was cancelled or reached its timeout.")
	case database.ErrStorage, database.ErrVerify, database.ErrBackup, database.ErrPassword, database.ErrQuery, database.ErrConnect, database.ErrLimit:
		fail(w, 422, "database", err.Error())
	case state.ErrInvalid:
		fail(w, 400, "settings", "Check the database settings or use one supported SQL statement. Changes require write mode.")
	default:
		appError(w, err)
	}
}
