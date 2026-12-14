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
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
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
	original := a
	var originalActive *state.Config
	if a.Active != nil {
		copy := *a.Active
		originalActive = &copy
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
		if err = h.reconcile(a); err != nil {
			return err
		}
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
	delete(h.samples, prefix)
	a.Active = nil
	a.Maintenance = false
	if err = h.activate(actor, a, "delete"); err != nil {
		return err
	}
	if err = h.RefreshRoutes(); err != nil {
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
		if port >= state.FirstPort+state.BlockSize && port < 30000 {
			if err = h.clearSlot(port); err != nil {
				h.db.RecordOutcome("launcher", "deployment.cleanup-failed", env+"/"+key, state.OutcomeFailure)
			}
		}
	}
	h.removeLogs(env, key)
	return nil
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
