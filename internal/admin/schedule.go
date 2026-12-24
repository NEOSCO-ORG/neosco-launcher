package admin

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/database"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (s *Server) schedule(w http.ResponseWriter, r *http.Request, v session) {
	env, key := r.PathValue("key"), r.PathValue("database")
	if v.identity.Role(env) != "admin" {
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
	d, _, err := s.db.DatabaseCredential(env, key)
	if err != nil {
		appError(w, err)
		return
	}

	p, err := s.db.Schedule(env, key)
	if err != nil {
		appError(w, err)
		return
	}
	if r.Method == "GET" {
		respond(w, 200, struct {
			state.Schedule
			Missing []string `json:"missing,omitempty"`
		}{p, database.MissingTools(d.Engine)})
		return
	}
	var req struct {
		Hours    *int
		Keep     int
		Encrypt  *bool
		Password string
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Hours == nil || *req.Hours != 0 && req.Encrypt == nil {
		databaseError(w, state.ErrInvalid)
		return
	}
	p.Hours, p.Keep = *req.Hours, req.Keep
	switch {
	case p.Hours == 0:
	case !*req.Encrypt:
		if req.Password != "" {
			databaseError(w, state.ErrInvalid)
			return
		}
		p.Encrypted, p.Wrapped, p.Recipient = false, "", ""
	case req.Password != "" || !p.Encrypted:
		if err = database.ProtectSchedule(&p, req.Password); err != nil {
			databaseError(w, err)
			return
		}
	}
	if err = s.db.SaveSchedule(v.user, p); err != nil {
		databaseError(w, err)
		return
	}
	w.WriteHeader(204)
}

// RunSchedules takes one catch-up copy after downtime, then resumes the interval.
func (s *Server) RunSchedules(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.runSchedulesOnce(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) runSchedulesOnce(ctx context.Context, now time.Time) {
	_, err := s.db.PruneAudit(now)
	s.db.Report(state.Incident{Reason: "Audit retention failed", Critical: true}, err != nil, now)
	s.runDue(ctx, now)
}
func (s *Server) runDue(ctx context.Context, now time.Time) {
	due, err := s.db.Due(now)
	if err != nil {
		return
	}
	for _, pair := range due {
		if ctx.Err() != nil {
			return
		}
		s.runScheduledBackup(ctx, now, pair[0], pair[1])
	}
}
func (s *Server) runScheduledBackup(ctx context.Context, now time.Time, env, key string) {
	slot := env + "/" + key
	if _, busy := s.databaseJobs.LoadOrStore(slot, true); busy {
		return
	}
	defer s.databaseJobs.Delete(slot)
	p, err := s.db.Schedule(env, key)
	if err != nil || p.Hours == 0 || p.Next > now.Unix() {
		return
	}
	d, password, err := s.db.DatabaseCredential(env, key)
	span := s.observe("database.scheduled-backup", env, "")
	outcome := "failed"
	if err == nil {
		job, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		target := database.Target{Profile: d, Path: s.db.DatabasePath(env, key), Password: password}
		item, err := target.ScheduledBackup(job, p)
		if err == nil {
			if saveErr := s.db.SaveSnapshot("scheduler", env, key, item); saveErr == nil {
				outcome = "success"
				if target.Prune(s.db, env, p.Keep) != nil {
					outcome = "prune failed"
				}
			} else if item.ID != "" {
				_ = os.RemoveAll(filepath.Join(filepath.Dir(target.Path), "backups", item.ID))
			}
		}
	}
	span.End(0, outcome != "success")
	if ctx.Err() == nil || outcome != "failed" {
		s.db.FinishSchedule(p, now, outcome)
		s.reportBackup(env, key, true, outcome != "success")
	}
}
