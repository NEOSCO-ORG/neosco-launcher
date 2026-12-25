package hosting

import (
	"context"
	"reflect"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// ReconcileStartup adopts verified surviving processes and applies each
// application's startup policy without creating duplicate instances. It runs
// after the public listener is available so restored processes can bind and
// pass readiness checks.
func (h *Host) ReconcileStartup(ctx context.Context) {
	if h.Address == "" {
		return
	}
	apps, err := h.db.Applications("")
	if err != nil {
		return
	}
	runBounded(ctx, len(apps), func(i int) {
		candidate := apps[i]
		if ctx.Err() != nil || candidate.Desired.Kind != "process" || candidate.Stopping || alive(candidate.Process) {
			return
		}
		unlock, err := h.locks.lockApp(ctx, candidate.Environment, candidate.Key)
		if err != nil {
			return
		}
		defer unlock()
		if ctx.Err() != nil {
			return
		}
		envApps, err := h.db.Applications(candidate.Environment)
		if err != nil {
			return
		}
		var a state.Application
		found := false
		for _, item := range envApps {
			if item.Key == candidate.Key {
				a, found = item, true
				break
			}
		}
		if !found || a.Desired.Kind != "process" || a.Stopping || alive(a.Process) {
			return
		}
		mode := a.Supervision.StartupMode()
		if mode == "manual" {
			// A process missing at boot must stay stopped, even when
			// crash recovery is configured for subsequent manual runs.
			if a.Active != nil {
				h.routesMu.Lock()
				h.manualAtBoot[a.Prefix()] = a.Process
				h.routesMu.Unlock()
			}
			return
		}
		scheduled, _ := h.Scheduled(a.Environment, a.Key)
		if scheduled || h.Paused(a.Environment) || a.Maintenance || a.Recovery.Blocked || a.Recovery.Due != 0 {
			return
		}
		recovering := a.Active != nil
		if recovering {
			if !exited(a.Process) {
				h.db.RecordOutcome("startup", "process.identity-uncertain", a.Environment+"/"+a.Key, state.OutcomeFailure)
				return
			}
			if a.Active.Kind != "process" || a.SecretRevision != a.AppliedRevision || !reflect.DeepEqual(a.Desired, *a.Active) {
				return
			}
			if a.Supervision.Crash && a.Recovery.Attempts >= a.Supervision.Limit {
				return
			}
		} else if mode != "always" || a.Process.PID != 0 {
			return
		}
		if err := h.launchCtx(ctx, "startup", &a, nil, nil, recovering); err != nil {
			if ctx.Err() != nil {
				return
			}
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
			return
		}
		if err := h.activate("startup", a, "start"); err != nil {
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
		}
	})
}
