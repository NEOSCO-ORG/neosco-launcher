package hosting

import (
	"context"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func (h *Host) refreshWindows() error {
	windows, err := h.db.Windows()
	if err != nil {
		return err
	}
	h.routesMu.Lock()
	h.windows = windows
	h.routesMu.Unlock()
	return nil
}
func (h *Host) Windows(env string) []state.Window {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	items := []state.Window{}
	for _, w := range h.windows {
		if w.Environment == env {
			items = append(items, w)
		}
	}
	return items
}
func (h *Host) scheduled(env, key string, now int64) (bool, bool) {
	active, waiting := false, false
	for _, w := range h.windows {
		if w.Environment == env && (w.App == "" || w.App == key) && w.Starts <= now {
			active = true
			waiting = waiting || w.Waiting
		}
	}
	return active, waiting
}
func (h *Host) Scheduled(env, key string) (bool, bool) {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	return h.scheduled(env, key, time.Now().Unix())
}
func (h *Host) Schedule(actor, env string, apps []string, start, end int64) error {
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
	if end <= time.Now().Unix() {
		return state.ErrInvalid
	}
	if err := h.db.ScheduleWindows(actor, env, apps, start, end); err != nil {
		return err
	}
	return h.refreshWindows()
}
func (h *Host) CancelWindow(actor, env, id string, override bool) error {
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
	for _, w := range h.Windows(env) {
		if w.ID != id {
			continue
		}
		action := "cancel"
		if override {
			action = "override"
		} else if w.Starts <= time.Now().Unix() {
			apps, err := h.db.Applications(env)
			if err != nil {
				return err
			}
			for _, app := range apps {
				if (w.App == "" || app.Key == w.App) && !h.Healthy(app) {
					return ErrAction
				}
			}
		}
		if err := h.db.EndWindow(actor, action, w, nil); err != nil {
			return err
		}
		return h.refreshWindows()
	}
	return state.ErrMissing
}

func (h *Host) RunWindows(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		if err := h.finishDue(ctx, time.Now()); err != nil {
			h.db.RecordOutcome("launcher", "maintenance.check-failed", "launcher", state.OutcomeFailure)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (h *Host) finishDue(ctx context.Context, now time.Time) error {
	if !h.mu.TryLock() {
		return nil
	}
	defer h.mu.Unlock()
	h.routesMu.RLock()
	windows := h.windows
	h.routesMu.RUnlock()
	for _, w := range windows {
		if now.Unix() < w.Ends {
			continue
		}
		apps, err := h.db.Applications(w.Environment)
		if err != nil {
			return err
		}
		var waiting []string
		for _, app := range apps {
			if ctx.Err() != nil {
				return nil
			}
			if w.App != "" && w.App != app.Key {
				continue
			}
			if !h.Healthy(app) {
				waiting = append(waiting, app.Key)
			}
		}
		if w.Waiting && len(waiting) > 0 {
			continue
		}
		action := "finished"
		if len(waiting) > 0 {
			action = "waiting"
		}
		if err = h.db.EndWindow("scheduler", action, w, waiting); err != nil {
			return err
		}
		if err = h.refreshWindows(); err != nil {
			return err
		}
	}
	return nil
}
