package admin

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/database"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) reserveDB(w http.ResponseWriter, env, key string) func() {
	slot := env + "/" + key
	if _, busy := s.databaseJobs.LoadOrStore(slot, true); busy {
		fail(w, 409, "busy", "Another operation is using this database.")
		return nil
	}
	return func() { s.databaseJobs.Delete(slot) }
}

func (s *Server) backups(w http.ResponseWriter, r *http.Request, v session) {
	env, key := r.PathValue("key"), r.PathValue("database")
	role := v.identity.Role(env)
	op := r.PathValue("operation")
	if role != "admin" && (role != "operator" || op == "restore") {
		denied(w)
		return
	}
	if r.Method == "POST" {
		release := s.reserveDB(w, env, key)
		if release == nil {
			return
		}
		defer release()
	}
	d, pass, err := s.db.DatabaseCredential(env, key)
	if err != nil {
		appError(w, err)
		return
	}

	history, err := s.db.Snapshots(env, key)
	if err != nil {
		appError(w, err)
		return
	}
	if r.Method == "GET" {
		respond(w, 200, history)
		return
	}
	var req struct {
		ID       string
		Confirm  string
		Password string
		Encrypt  bool
	}
	if !decode(w, r, &req) {
		return
	}
	if err = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(31 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		databaseError(w, database.ErrBackup)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	t := database.Target{Profile: d, Path: s.db.DatabasePath(env, key), Password: pass}
	if op == "backup" {
		if req.Encrypt != (req.Password != "") || req.ID != "" || req.Confirm != "" {
			databaseError(w, state.ErrInvalid)
			return
		}
		var item state.Snapshot
		span := s.observe("database.backup", env, "")
		item, err = t.Backup(ctx, req.Password)
		if err == nil {
			if err = s.db.SaveSnapshot(v.user, env, key, item); err != nil && item.ID != "" {
				_ = os.RemoveAll(filepath.Join(filepath.Dir(t.Path), "backups", item.ID))
			}
		}
		span.End(0, err != nil)
		s.reportBackup(env, key, false, err != nil)
	} else {
		if req.Confirm != env+"/"+key {
			fail(w, 400, "confirmation", "Enter the exact environment and database key to confirm replacement.")
			return
		}
		var selected state.Snapshot
		for _, item := range history {
			if item.ID == req.ID {
				selected = item
				break
			}
		}
		if selected.ID == "" {
			appError(w, state.ErrMissing)
			return
		}
		if err = s.db.Record(v.user, "database.restore-requested", env+"/"+key+"/"+selected.ID); err != nil {
			appError(w, err)
			return
		}
		span := s.observe("database.restore", env, "")
		err = t.Restore(ctx, selected, req.Password)
		span.End(0, err != nil)
		if err == nil {
			err = s.db.Record(v.user, "database.restore", env+"/"+key+"/"+selected.ID)
		}
	}
	if err != nil {
		s.db.RecordOutcome(v.user, "database."+op+".failed", env+"/"+key, state.OutcomeFailure)
		databaseError(w, err)
		return
	}
	w.WriteHeader(204)
}
