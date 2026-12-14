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
		if h.Paused(a.Environment) || a.Maintenance || a.Stopping {
			continue
		}
		mode := a.Supervision.StartupMode()
		if a.Desired.Kind != "process" {
			if mode != "always" || a.Active != nil {
				continue
			}
			if err := h.ready(a.Desired); err != nil {
				h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
				continue
			}
			a.Active = &a.Desired
			if err := h.db.Transition("startup", a, "start"); err != nil {
				h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
				continue
			}
			if err := h.activate("startup", a, "start"); err != nil {
				h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
			}
			continue
		}
		// A verified live process is adopted in place, never restarted.
		if alive(a.Process) {
			continue
		}
		if mode == "manual" {
			continue
		}
		if a.Active == nil && mode != "always" {
			continue
		}
		if a.Active != nil {
			// Never activate unapplied configuration or stale credentials.
			if a.Active.Kind != "process" || a.SecretRevision != a.AppliedRevision || !reflect.DeepEqual(a.Desired, *a.Active) {
				continue
			}
		}
		if err := h.start("startup", &a, nil, nil); err != nil {
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
			continue
		}
		if err := h.activate("startup", a, "start"); err != nil {
			h.db.RecordOutcome("startup", "process.startup-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
		}
	}
}
