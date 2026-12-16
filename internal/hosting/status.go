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

// DirectoryStatus reads the routing and supervision snapshots. Listing a
// directory never opens a new connection to each application.
func (h *Host) DirectoryStatus(env, key string) string {
	if h.Paused(env) {
		return "Paused"
	}
	if active, waiting := h.Scheduled(env, key); active {
		if waiting {
			return "Awaiting readiness"
		}
		return "Maintenance"
	}
	a := state.Application{Environment: env, Key: key}
	prefix := a.Prefix()
	h.routesMu.RLock()
	route, found := h.routes[prefix]
	h.routesMu.RUnlock()
	if found {
		a = route
	}
	if a.Maintenance {
		return "On hold"
	}
	if a.Stopping {
		return "Stopping"
	}
	if _, ok := h.starting.Load(prefix); ok {
		return "Starting"
	}
	if _, ok := h.failedStarts.Load(prefix); ok {
		return "Failed"
	}
	if a.Active == nil {
		return "Stopped"
	}
	if h.Address == "" {
		return "Unavailable"
	}
	if a.Active.Kind == "static" && a.Active.APIApp == "" && !h.Healthy(a) {
		return "Unavailable"
	}
	if failed, ok := h.failures.Load(prefix); ok && failed.(probeStreak).process == a.Process {
		return "Health check failed"
	}
	return "Running"
}
