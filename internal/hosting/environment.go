package hosting

import (
	"context"
	"errors"
	"reflect"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type EnvironmentResult struct {
	App    string `json:"app"`
	Status string `json:"status"`
}

func (h *Host) Paused(env string) bool {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	return h.paused[env]
}

func (h *Host) setPaused(actor, env string, paused bool) error {
	if err := h.db.SetPaused(actor, env, paused); err != nil {
		return err
	}
	h.routesMu.Lock()
	h.paused[env] = paused
	h.routesMu.Unlock()
	return nil
}

// Environment changes are explicit. Close admission before the first stop
// and reopen only after all selected applications have had a chance to start.
func (h *Host) ControlEnvironment(ctx context.Context, actor, env, action string, confirmed bool) ([]EnvironmentResult, error) {
	if env == "" {
		return nil, ErrAction
	}
	unlock, ok := h.locks.tryLockEnv(env)
	if !ok {
		return nil, ErrBusy
	}
	defer unlock()
	if action == "reload" {
		if h.Address == "" || h.Paused(env) {
			return nil, ErrAction
		}
		return h.reloadPending(ctx, actor, env)
	}
	if action != "start" && action != "stop" && action != "restart" {
		return nil, ErrAction
	}
	if action != "start" && !confirmed {
		return nil, ErrDowntime
	}
	if action != "stop" && h.Address == "" || action == "restart" && h.Paused(env) {
		return nil, ErrAction
	}
	if action != "start" {
		if err := h.setPaused(actor, env, true); err != nil {
			return nil, err
		}
	}
	apps, err := h.db.Applications(env)
	if err != nil {
		return nil, err
	}
	results := make([]EnvironmentResult, len(apps))
	stopIdx := make([]int, 0, len(apps))
	for i, a := range apps {
		results[i] = EnvironmentResult{App: a.Key, Status: "kept stopped"}
		if a.Active != nil {
			results[i].Status = "running"
			if action != "start" || a.Stopping {
				stopIdx = append(stopIdx, i)
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	runBounded(ctx, len(stopIdx), func(k int) {
		i := stopIdx[k]
		a := apps[i]
		if err := h.changeLocked(actor, env, a.Key, "stop"); err != nil {
			results[i].Status = "stop failed"
		} else {
			results[i].Status = "stopped"
		}
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if action == "stop" {
		return results, nil
	}
	apps, err = h.db.Applications(env)
	if err != nil {
		return nil, err
	}
	startIdx := make([]int, 0, len(apps))
	for i, a := range apps {
		if a.Active != nil || a.Resume == nil {
			continue
		}
		startIdx = append(startIdx, i)
	}
	runBounded(ctx, len(startIdx), func(k int) {
		i := startIdx[k]
		a := apps[i]
		if err := h.resumeApp(actor, a); err != nil {
			results[i].Status = "start failed"
			if errors.Is(err, state.ErrStale) {
				results[i].Status = "review credentials"
			}
		} else {
			results[i].Status = "started"
		}
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err = h.setPaused(actor, env, false); err != nil {
		return nil, err
	}
	return results, nil
}

func (h *Host) resumeApp(actor string, a state.Application) error {
	// Keep edits pending. Never silently substitute fresh grants when
	// resuming formerly active code.
	if a.Resume.Kind != a.Desired.Kind {
		return ErrConfiguration
	}
	a.Desired = *a.Resume
	if a.Desired.Release != nil {
		apps, err := h.db.Applications(a.Environment)
		if err != nil {
			return err
		}
		if err = checkAPILinks(a, apps); err != nil {
			return err
		}
	}
	if a.Desired.Kind == "process" {
		if a.AppliedRevision != a.SecretRevision {
			return state.ErrStale
		}
		if err := h.start(actor, &a, nil, nil); err != nil {
			return err
		}
	} else {
		if err := h.ready(a.Desired); err != nil {
			return err
		}
		h.apiLinkMu.Lock()
		var err error
		if a.Desired.Release != nil {
			var apps []state.Application
			apps, err = h.db.Applications(a.Environment)
			if err == nil {
				err = checkAPILinks(a, apps)
			}
		}
		if err == nil {
			a.Active = &a.Desired
			err = h.db.Transition(actor, a, "start")
		}
		h.apiLinkMu.Unlock()
		if err != nil {
			return err
		}
	}
	return h.activate(actor, a, "start")
}

// reloadPending holds the same operation lock as an individual reload.
// A bulk action cannot authorize a release, a stop, or downtime.
func (h *Host) reloadPending(ctx context.Context, actor, env string) ([]EnvironmentResult, error) {
	apps, err := h.db.Applications(env)
	if err != nil {
		return nil, err
	}
	results := []EnvironmentResult{}
	for _, a := range apps {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if a.Active == nil || a.SecretRevision == a.AppliedRevision && reflect.DeepEqual(a.Desired, *a.Active) {
			continue
		}
		result := EnvironmentResult{App: a.Key}
		scheduled, _ := h.Scheduled(env, a.Key)
		switch {
		case scheduled || a.Maintenance || a.Stopping:
			result.Status = "skipped during maintenance or stop"
		case a.Desired.Release != nil || a.Active.Release != nil:
			result.Status = "requires release approval"
		case a.Active.Kind == "process" && (!a.Active.CanOverlap() || !a.Desired.CanOverlap()):
			result.Status = "requires downtime confirmation"
		default:
			if err := h.changeLocked(actor, env, a.Key, "reload"); err != nil {
				result.Status = "reload failed"
			} else {
				result.Status = "reloaded"
			}
		}
		results = append(results, result)
	}
	return results, nil
}
