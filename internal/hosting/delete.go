package hosting

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrConfirmation = errors.New("confirm the destructive application action")

// DeleteApplication stops a running process and removes launcher-owned state
// only after confirmation. Operator-owned paths and database data stay on disk.
func (h *Host) DeleteApplication(actor, env, key string, confirm bool) error {
	if !confirm {
		return ErrConfirmation
	}
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	return h.deleteApplicationLocked(actor, env, key)
}

func (h *Host) stopApplicationLocked(actor, env, key string) error {
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	var a state.Application
	found := false
	for _, item := range apps {
		if item.Key == key {
			a, found = item, true
			break
		}
	}
	if !found {
		return state.ErrMissing
	}
	if a.Stopping {
		if err = h.finishStop(actor, &a); err != nil {
			return err
		}
	} else if a.Active != nil || a.Process.PID != 0 {
		if err = h.changeLocked(actor, env, key, "stop"); err != nil {
			return err
		}
	}
	apps, err = h.db.Applications(env)
	if err != nil {
		return err
	}
	found = false
	for _, item := range apps {
		if item.Key == key {
			a, found = item, true
			break
		}
	}
	if !found {
		return state.ErrMissing
	}
	pending, err := h.db.Pending(env, key)
	if err != nil {
		return err
	}
	if pending.Port != 0 {
		return h.reconcile(a)
	}
	return nil
}

func (h *Host) deleteApplicationLocked(actor, env, key string) error {
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	var original state.Application
	found := false
	for _, item := range apps {
		if item.Key == key {
			original, found = item, true
			break
		}
	}
	if !found {
		return state.ErrMissing
	}
	var originalActive *state.Config
	if original.Active != nil {
		copy := *original.Active
		originalActive = &copy
	}
	if err = h.stopApplicationLocked(actor, env, key); err != nil {
		return err
	}
	route := h.Route(env, key)
	removed, err := h.db.DeleteApplication(actor, env, key)
	if err != nil {
		return err
	}
	if route.Port > 0 {
		h.dedicatedMu.Lock()
		if server := h.dedicated[route.Port]; server != nil {
			server.Close()
			delete(h.dedicated, route.Port)
		}
		h.dedicatedMu.Unlock()
	}
	prefix := original.Prefix()
	h.failures.Delete(prefix)
	h.failedStarts.Delete(prefix)
	h.starting.Delete(prefix)
	h.samplesMu.Lock()
	delete(h.samples, prefix)
	h.samplesMu.Unlock()
	h.versionedAssets.invalidate(prefix)
	if original.Desired.Kind == "static" && original.Desired.Path != "" {
		h.rootCache.evict(rootKey(original.Desired), false)
	}
	if originalActive != nil && originalActive.Kind == "static" && originalActive.Path != "" {
		h.rootCache.evict(rootKey(*originalActive), false)
	}
	original.Active = nil
	original.Maintenance = false
	if err = h.activate(actor, original, "delete"); err != nil {
		return err
	}
	if err = h.RefreshRoutes(); err != nil {
		return err
	}
	h.windowsMu.Lock()
	err = h.refreshWindows()
	h.windowsMu.Unlock()
	if err != nil {
		return err
	}
	configs := []state.Config{original.Desired}
	if originalActive != nil {
		configs = append(configs, *originalActive)
	}
	for _, deployment := range removed {
		configs = append(configs, deployment.Config)
	}
	for _, config := range configs {
		h.removeArtifact(config, nil)
	}
	ports := map[int]bool{original.Port: true}
	if original.Process.Port > 0 {
		ports[original.Process.Port] = true
	}
	for port := range ports {
		if h.db.Ports().ProcessPort(port) {
			if err = h.clearSlot(port); err != nil {
				h.db.RecordOutcome("launcher", "deployment.cleanup-failed", env+"/"+key, state.OutcomeFailure)
			}
		}
	}
	h.removeLogs(env, key)
	return nil
}

// DeleteEnvironment stops every managed application, removes all application
// and database profiles, and deletes remaining environment-scoped records.
func (h *Host) DeleteEnvironment(actor, env string, confirm bool) error {
	if !confirm {
		return ErrConfirmation
	}
	unlock, ok := h.locks.tryLockEnv(env)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	envs, err := h.db.Environments()
	if err != nil {
		return err
	}
	found := false
	for _, item := range envs {
		if item.Key == env {
			found = true
			break
		}
	}
	if !found {
		return state.ErrMissing
	}
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	for _, app := range apps {
		if err = h.stopApplicationLocked(actor, env, app.Key); err != nil {
			return err
		}
	}
	for _, app := range apps {
		if err = h.deleteApplicationLocked(actor, env, app.Key); err != nil {
			return err
		}
	}
	h.versionedAssets.invalidateEnv(env)
	databases, err := h.db.Databases(env)
	if err != nil {
		return err
	}
	for _, database := range databases {
		if err = h.db.DeleteDatabase(actor, env, database.Key); err != nil {
			return err
		}
		if err = h.db.RemoveDatabaseFiles(env, database.Key); err != nil {
			h.db.RecordOutcome(actor, "environment.delete-files.failed", env+"/"+database.Key, state.OutcomeFailure)
			return err
		}
	}
	if err = h.db.DeleteEnvironment(actor, env); err != nil {
		return err
	}
	h.routesMu.Lock()
	delete(h.paused, env)
	h.routesMu.Unlock()
	var cleanupErr error
	if err = h.db.RemoveEnvironmentFiles(env); err != nil {
		h.db.RecordOutcome(actor, "environment.delete-files.failed", env, state.OutcomeFailure)
		cleanupErr = err
	}
	if err = h.db.RemoveLogDirectory(env); err != nil {
		h.db.RecordOutcome(actor, "environment.delete-files.failed", env, state.OutcomeFailure)
		if cleanupErr == nil {
			cleanupErr = err
		}
	}
	h.windowsMu.Lock()
	err = h.refreshWindows()
	h.windowsMu.Unlock()
	if err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if err = h.RefreshRoutes(); err != nil && cleanupErr == nil {
		cleanupErr = err
	}
	if err = h.Traffic.Reload(); err != nil {
		h.db.RecordOutcome(actor, "environment.reload-failed", env, state.OutcomeFailure)
		if cleanupErr == nil {
			cleanupErr = err
		}
	}
	return cleanupErr
}

func (h *Host) removeLogs(env, key string) {
	dir := filepath.Join(h.db.DataDir(), "logs", env)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			h.db.RecordOutcome("launcher", "deployment.cleanup-failed", env+"/"+key, state.OutcomeFailure)
		}
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if name != key+".log" && !strings.HasPrefix(name, key+".") {
			continue
		}
		if err = os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			h.db.RecordOutcome("launcher", "deployment.cleanup-failed", env+"/"+key, state.OutcomeFailure)
		}
	}
	_ = os.Remove(dir)
}
