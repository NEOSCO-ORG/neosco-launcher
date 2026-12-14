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
	if !h.mu.TryLock() {
		return summary, ErrBusy
	}
	defer h.mu.Unlock()
	apps, err := h.db.Applications("")
	if err != nil {
		return summary, err
	}
	for _, a := range apps {
		if ctx.Err() != nil {
			_ = h.db.RecordOutcome(actor, "applications.stop-all", "launcher", state.OutcomeFailure)
			return summary, ctx.Err()
		}
		if a.Active == nil && !a.Stopping {
			continue
		}
		row := StopAllResult{Environment: a.Environment, App: a.Key, Status: "stopped"}
		if err := h.changeLocked(actor, a.Environment, a.Key, "stop"); err != nil {
			row.Status = "stop failed"
			summary.Failed++
		} else {
			summary.Stopped++
		}
		summary.Results = append(summary.Results, row)
	}
	outcome := state.OutcomeSuccess
	if summary.Failed > 0 {
		outcome = state.OutcomeFailure
	}
	_ = h.db.RecordOutcome(actor, "applications.stop-all", "launcher", outcome)
	return summary, nil
}
