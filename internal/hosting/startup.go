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
	h.mu.Lock()
	defer h.mu.Unlock()
	apps, err := h.db.Applications("")
	if err != nil {
		return
	}
	for _, a := range apps {
		if ctx.Err() != nil {
			return
		}
		if a.Desired.Kind != "process" || a.Stopping || alive(a.Process) {
			continue
		}
		mode := a.Supervision.StartupMode()
		if mode == "manual" {
			// A process missing at boot must stay stopped, even when
			// crash recovery is configured for subsequent manual runs.
			if a.Active != nil {
				h.manualAtBoot[a.Prefix()] = a.Process
			}
			continue
		}
		scheduled, _ := h.Scheduled(a.Environment, a.Key)
		if scheduled || h.Paused(a.Environment) || a.Maintenance || a.Recovery.Blocked || a.Recovery.Due != 0 {
			continue
		}
		recovering := a.Active != nil
		if recovering {
			if !exited(a.Process) {
				h.db.RecordOutcome("startup", "process.identity-uncertain", a.Environment+"/"+a.Key, state.OutcomeFailure)
				continue
			}
			if a.Active.Kind != "process" || a.SecretRevision != a.AppliedRevision || !reflect.DeepEqual(a.Desired, *a.Active) {
				continue
			}
			if a.Supervision.Crash && a.Recovery.Attempts >= a.Supervision.Limit {
				continue
			}
		} else if mode != "always" || a.Process.PID != 0 {
			continue
		}
		if err := h.launchCtx(ctx, "startup", &a, nil, nil, recovering); err != nil {
			if ctx.Err() != nil {
				return
			}
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
			continue
		}
		if err := h.activate("startup", a, "start"); err != nil {
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
		}
	}
}
