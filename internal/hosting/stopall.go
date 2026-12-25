package hosting

import (
	"context"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type StopAllResult struct {
	Environment string `json:"environment"`
	App         string `json:"app"`
	Status      string `json:"status"`
}

type StopAllSummary struct {
	Stopped int             `json:"stopped"`
	Failed  int             `json:"failed"`
	Results []StopAllResult `json:"results"`
}

// StopAll is the explicit host-wide stop operation. Normal launcher shutdown
// never calls it, so managed children stay alive across engine restarts.
func (h *Host) StopAll(ctx context.Context, actor string) (StopAllSummary, error) {
	summary := StopAllSummary{Results: []StopAllResult{}}
	unlock, ok := h.locks.tryLockHost()
	if !ok {
		return summary, ErrBusy
	}
	defer unlock()
	apps, err := h.db.Applications("")
	if err != nil {
		return summary, err
	}
	targets := make([]state.Application, 0, len(apps))
	for _, a := range apps {
		if a.Active == nil && !a.Stopping {
			continue
		}
		targets = append(targets, a)
	}
	rows := make([]StopAllResult, len(targets))
	done := make([]bool, len(targets))
	failed := make([]bool, len(targets))
	runBounded(ctx, len(targets), func(i int) {
		a := targets[i]
		row := StopAllResult{Environment: a.Environment, App: a.Key, Status: "stopped"}
		if err := h.changeLocked(actor, a.Environment, a.Key, "stop"); err != nil {
			row.Status = "stop failed"
			failed[i] = true
		}
		rows[i] = row
		done[i] = true
	})
	for i := range targets {
		if !done[i] {
			continue
		}
		if failed[i] {
			summary.Failed++
		} else {
			summary.Stopped++
		}
		summary.Results = append(summary.Results, rows[i])
	}
	if ctx.Err() != nil {
		_ = h.db.RecordOutcome(actor, "applications.stop-all", "launcher", state.OutcomeFailure)
		return summary, ctx.Err()
	}
	outcome := state.OutcomeSuccess
	if summary.Failed > 0 {
		outcome = state.OutcomeFailure
	}
	_ = h.db.RecordOutcome(actor, "applications.stop-all", "launcher", outcome)
	return summary, nil
}
