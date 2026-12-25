package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

func (s *Server) WithUpdates(publicKey ed25519.PublicKey, executable string, shutdown func()) *Server {
	s.updateKey = publicKey
	s.updateExe = executable
	s.updateShutdown = shutdown
	s.updateSpawn = update.SpawnHelper
	s.updateSelfCheck = update.SelfCheck
	s.updateServiceManager = os.Getenv("NEOSCO_SERVICE_MANAGER")
	return s
}

func (s *Server) updateConfig() (state.UpdateConfig, error) {
	cfg, err := s.db.UpdateConfig()
	if err != nil {
		return cfg, err
	}
	if cfg.URL == "" {
		cfg.URL = update.DefaultMetadataURL
	}
	return cfg, nil
}

func (s *Server) updateScope(cfg state.UpdateConfig) string {
	identity := fmt.Sprintf("%q:%q:%d:%x:%s/%s", cfg.URL, s.version, cfg.IntervalHours, s.updateKey, runtime.GOOS, runtime.GOARCH)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(identity)))
}

func (s *Server) updates(w http.ResponseWriter, r *http.Request, v session) {
	cfg, err := s.updateConfig()
	if err != nil {
		fail(w, 500, "state", "Cannot read update settings.")
		return
	}
	result := map[string]any{
		"current":        s.version,
		"url":            cfg.URL,
		"intervalHours":  cfg.IntervalHours,
		"keyConfigured":  len(s.updateKey) == ed25519.PublicKeySize,
		"desktopManaged": update.DesktopManaged(s.updateExe),
		"packageManaged": update.ManagedOwner(s.updateExe) == "package",
		"serviceManager": s.updateServiceManager,
	}
	if check, err := update.LoadCheck(update.CheckPath(s.db.DataDir()), s.updateScope(cfg)); err == nil {
		result["check"] = check
	}
	if status, err := update.LoadStatus(update.StatusPath(s.db.DataDir())); err == nil {
		result["status"] = status
	}
	respond(w, 200, result)
}

func (s *Server) configureUpdates(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		URL           string `json:"url"`
		IntervalHours int    `json:"intervalHours"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.URL == "" {
		req.URL = update.DefaultMetadataURL
	}
	if _, err := update.ValidateURL(req.URL); err != nil {
		fail(w, 400, "url", "Enter an HTTPS update metadata URL without credentials, query or fragment, or leave it empty.")
		return
	}
	if req.IntervalHours < 0 || req.IntervalHours > 720 {
		fail(w, 400, "interval", "Choose an update check interval from 0 to 720 hours. Zero disables scheduled checks.")
		return
	}
	if err := s.db.SetUpdateSettings(v.user, req.URL, req.IntervalHours); err != nil {
		if errors.Is(err, state.ErrInvalid) {
			fail(w, 400, "settings", "Check the update URL and interval.")
			return
		}
		fail(w, 500, "state", "Cannot save update settings.")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) checkUpdates(w http.ResponseWriter, r *http.Request, v session) {
	var req struct{}
	if !decode(w, r, &req) {
		return
	}
	result, err := s.performUpdateCheck(r.Context(), v.user, time.Now())
	if err != nil {
		fail(w, 422, "update", err.Error())
		return
	}
	respond(w, 200, result)
}

func (s *Server) performUpdateCheck(ctx context.Context, actor string, now time.Time) (update.CheckResult, error) {
	cfg, err := s.updateConfig()
	if err != nil {
		return update.CheckResult{}, err
	}
	result := update.CheckResult{Current: s.version, CheckedAt: now.Unix()}
	if cfg.URL == "" {
		err = update.ErrURL
		result.Error = "Configure an update metadata URL first."
		return result, err
	}
	if len(s.updateKey) != ed25519.PublicKeySize {
		result.Error = update.ErrKey.Error()
		return result, update.ErrKey
	}
	result, err = update.Check(ctx, s.version, cfg.URL, s.updateKey, s.transport, now)
	if cfg.IntervalHours > 0 {
		result.NextCheck = now.Add(time.Duration(cfg.IntervalHours) * time.Hour).Unix()
	}
	if saveErr := update.SaveCheck(update.CheckPath(s.db.DataDir()), s.updateScope(cfg), result); saveErr != nil && err == nil {
		err = saveErr
	}
	if err != nil {
		result.Error = err.Error()
		_ = s.db.RecordOutcome(actor, "update.check", "launcher", state.OutcomeFailure)
		return result, err
	}
	target := result.Version
	if target == "" {
		target = "launcher"
	}
	_ = s.db.RecordOutcome(actor, "update.check", target, state.OutcomeSuccess)
	return result, nil
}

func (s *Server) applyUpdate(w http.ResponseWriter, r *http.Request, v session) {
	var req struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
		Confirm bool   `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		fail(w, 500, "deadline", "Could not begin update.")
		return
	}
	// Keep ownership of the single on-disk plan through helper handoff.
	s.stateMu.Lock()
	dispatchedPreviously := s.updateDispatched
	s.stateMu.Unlock()
	canResetDispatched := false
	if dispatchedPreviously {
		// A helper can fail before shutdown. Its deferred plan cleanup must
		// finish before a retry can safely reuse the same paths.
		status, err := update.LoadStatus(update.StatusPath(s.db.DataDir()))
		_, planErr := os.Stat(update.PlanPath(s.db.DataDir()))
		if err == nil && status.State == "failed" && errors.Is(planErr, os.ErrNotExist) {
			canResetDispatched = true
		}
	}
	s.stateMu.Lock()
	if s.updateDispatched && canResetDispatched {
		s.updateDispatched = false
		s.applyingUpdate = false
	}
	if s.applyingUpdate {
		s.stateMu.Unlock()
		fail(w, 409, "busy", "An update is already in progress.")
		return
	}
	s.applyingUpdate = true
	s.stateMu.Unlock()
	dispatched := false
	defer func() {
		if !dispatched {
			s.stateMu.Lock()
			s.applyingUpdate = false
			s.stateMu.Unlock()
		}
	}()
	target := req.Version
	if target == "" {
		target = "launcher"
	}
	recordFailure := func() {
		_ = s.db.RecordOutcome(v.user, "update.apply", target, state.OutcomeFailure)
	}
	exe := s.updateExe
	if exe == "" {
		if resolved, err := os.Executable(); err == nil {
			if path, err := filepath.EvalSymlinks(resolved); err == nil {
				resolved = path
			}
			exe = resolved
		}
	}
	switch update.ManagedOwner(exe) {
	case "desktop":
		recordFailure()
		fail(w, 409, "owner", "This engine is managed by the desktop package. Install the complete desktop package to update the launcher.")
		return
	case "package":
		recordFailure()
		fail(w, 409, "owner", "This engine is managed by a system package. Update through the package manager.")
		return
	}
	if !req.Confirm {
		fail(w, 400, "confirmation", "Confirm that the launcher will restart to install this update.")
		return
	}
	if len(s.updateKey) != ed25519.PublicKeySize {
		recordFailure()
		fail(w, 422, "update", update.ErrKey.Error())
		return
	}
	cfg, err := s.updateConfig()
	if err != nil || cfg.URL == "" {
		recordFailure()
		fail(w, 422, "update", "Configure an update metadata URL first.")
		return
	}
	if s.updateServiceManager != "" && !update.ValidServiceManager(s.updateServiceManager) {
		recordFailure()
		fail(w, 422, "service", "Unsupported service manager ownership for launcher updates.")
		return
	}
	manifest, err := update.FetchManifest(r.Context(), cfg.URL, s.updateKey, s.transport)
	if err != nil {
		recordFailure()
		fail(w, 422, "update", err.Error())
		return
	}
	artifact, err := update.SelectArtifact(manifest, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		recordFailure()
		fail(w, 422, "update", err.Error())
		return
	}
	if manifest.Version != req.Version || artifact.SHA256 != req.SHA256 {
		recordFailure()
		fail(w, 409, "changed", "The available update changed since it was checked. Check for updates again.")
		return
	}
	if !update.Newer(s.version, manifest.Version) {
		recordFailure()
		fail(w, 422, "update", "This version is not newer than the running launcher.")
		return
	}
	staged, err := update.Download(r.Context(), cfg.URL, artifact, s.transport, s.db.DataDir())
	if err != nil {
		recordFailure()
		fail(w, 422, "update", err.Error())
		return
	}
	selfCheck := s.updateSelfCheck
	if selfCheck == nil {
		selfCheck = update.SelfCheck
	}
	if err = selfCheck(r.Context(), staged, manifest.Version); err != nil {
		_ = os.Remove(staged)
		recordFailure()
		fail(w, 422, "selfcheck", "The staged launcher failed its self-check and was not installed.")
		return
	}
	backup, err := update.PrepareBackup(exe, s.db.DataDir())
	if err != nil {
		_ = os.Remove(staged)
		recordFailure()
		fail(w, 500, "backup", "Could not preserve the current launcher before updating.")
		return
	}
	watchdog := s.updateWatchdogSeconds
	if watchdog <= 0 {
		watchdog = update.DefaultWatchdogSeconds
	}
	plan := update.Plan{
		ParentPID:       os.Getpid(),
		Executable:      exe,
		Staged:          staged,
		Size:            artifact.Size,
		Backup:          backup,
		DataDir:         s.db.DataDir(),
		Version:         manifest.Version,
		PreviousVersion: s.version,
		SHA256:          artifact.SHA256,
		AdminURL:        "http://" + s.addr + Base,
		RuntimePath:     filepath.Join(s.db.DataDir(), "runtime.json"),
		LogPath:         update.HelperLogPath(s.db.DataDir()),
		WatchdogSeconds: watchdog,
		ServiceManager:  s.updateServiceManager,
	}
	planPath := update.PlanPath(s.db.DataDir())
	if err = update.SavePlan(planPath, plan); err != nil {
		_ = os.Remove(staged)
		recordFailure()
		fail(w, 500, "state", "Cannot write the update plan.")
		return
	}
	status := update.Status{
		State:           "restarting",
		CurrentVersion:  s.version,
		TargetVersion:   manifest.Version,
		TargetSHA256:    artifact.SHA256,
		PreviousVersion: s.version,
		Message:         "Update scheduled; waiting for the update helper.",
		UpdatedAt:       time.Now().Unix(),
	}
	if err = update.SaveStatus(update.StatusPath(s.db.DataDir()), status); err != nil {
		_ = os.Remove(planPath)
		_ = os.Remove(staged)
		recordFailure()
		fail(w, 500, "state", "Cannot write the update status.")
		return
	}
	spawn := s.updateSpawn
	if spawn == nil {
		spawn = update.SpawnHelper
	}
	// Run the verified current version from its private copy. On Windows
	// an active helper using the installed image prevents its replacement.
	if err = spawn(backup, planPath, plan.LogPath); err != nil {
		_ = os.Remove(planPath)
		_ = os.Remove(staged)
		status.State = "failed"
		status.Message = "Could not start the update helper."
		status.UpdatedAt = time.Now().Unix()
		_ = update.SaveStatus(update.StatusPath(s.db.DataDir()), status)
		recordFailure()
		fail(w, 500, "helper", "Could not start the update helper. The running launcher was not changed.")
		return
	}
	s.stateMu.Lock()
	s.updateDispatched = true
	s.stateMu.Unlock()
	dispatched = true
	_ = s.db.RecordOutcome(v.user, "update.apply", manifest.Version, state.OutcomeSuccess)
	respond(w, 202, map[string]any{"status": "restarting", "version": manifest.Version, "sha256": artifact.SHA256})
}

func (s *Server) updateShutdownHandler(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !decode(w, r, &req) {
		return
	}
	s.stateMu.Lock()
	token := s.localToken
	shutdown := s.updateShutdown
	s.stateMu.Unlock()
	if !same(r.Header.Get("X-Neosco-Local-Token"), token) {
		fail(w, 401, "credential", "Use the local launcher credential.")
		return
	}
	respond(w, 202, map[string]string{"status": "shutting down"})
	if shutdown != nil {
		go func() {
			time.Sleep(100 * time.Millisecond)
			shutdown()
		}()
	}
}

func (s *Server) RunUpdates(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		s.runUpdateDue(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) runUpdateDue(ctx context.Context, now time.Time) {
	cfg, err := s.updateConfig()
	if err != nil || cfg.URL == "" || cfg.IntervalHours <= 0 || ctx.Err() != nil {
		return
	}
	if record, err := update.LoadCheck(update.CheckPath(s.db.DataDir()), s.updateScope(cfg)); err == nil && record.NextCheck > now.Unix() {
		return
	}
	_, _ = s.performUpdateCheck(ctx, "scheduler", now)
}
