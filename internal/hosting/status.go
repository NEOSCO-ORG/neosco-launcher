package hosting

import "github.com/NEOSCO-ORG/neosco-launcher/internal/state"

type probeStreak struct {
	process state.Process
	count   int
}

// Only scheduled probes count. Opening the console or scraping metrics
// must not accelerate the failure threshold.
func (h *Host) recordProbe(a state.Application, healthy bool) int {
	key := a.Prefix()
	if healthy {
		h.failures.Delete(key)
		return 0
	}
	stored, _ := h.failures.Load(key)
	streak, _ := stored.(probeStreak)
	if streak.process != a.Process {
		streak = probeStreak{process: a.Process}
	}
	streak.count = min(30, streak.count+1)
	h.failures.Store(key, streak)
	return streak.count
}

func (h *Host) Observed(a state.Application, healthy bool) string {
	if a.Stopping {
		return "stopping"
	}
	if _, starting := h.starting.Load(a.Prefix()); starting {
		return "starting"
	}
	if a.Active == nil {
		if a.Resume != nil && !h.Paused(a.Environment) {
			return "failed"
		}
		if _, failed := h.failedStarts.Load(a.Prefix()); failed {
			return "failed"
		}
		return "stopped"
	}
	if healthy {
		return "running"
	}
	if a.Active.Kind == "process" {
		if a.Recovery.Blocked {
			return "crash-loop"
		}
		if !alive(a.Process) {
			return "failed"
		}
		stored, _ := h.failures.Load(a.Prefix())
		streak, _ := stored.(probeStreak)
		if streak.process != a.Process || streak.count < a.Supervision.Failures {
			return "checking"
		}
	}
	return "unhealthy"
}
