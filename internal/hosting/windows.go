package hosting

import (
	"context"
	"reflect"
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
func (h *Host) findWindow(env, id string) (state.Window, bool) {
	for _, w := range h.Windows(env) {
		if w.ID == id {
			return w, true
		}
	}
	return state.Window{}, false
}

func windowTargets(w state.Window, apps []state.Application) []state.Application {
	var targets []state.Application
	for _, app := range apps {
		if w.App == "" || app.Key == w.App {
			targets = append(targets, app)
		}
	}
	return targets
}

func (h *Host) CancelWindow(actor, env, id string, override bool) error {
	if !h.mu.TryLock() {
		return ErrBusy
	}
	w, found := h.findWindow(env, id)
	if !found {
		h.mu.Unlock()
		return state.ErrMissing
	}
	action := "cancel"
	if override {
		action = "override"
	}
	if override || w.Starts > time.Now().Unix() {
		defer h.mu.Unlock()
		if err := h.db.EndWindow(actor, action, w, nil); err != nil {
			return err
		}
		return h.refreshWindows()
	}
	apps, err := h.db.Applications(env)
	h.mu.Unlock()
	if err != nil {
		return err
	}
	targets := windowTargets(w, apps)
	health := h.HealthyBatch(context.Background(), targets)
	for _, app := range targets {
		if !health[app.Prefix()] {
			return ErrAction
		}
	}
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
	cur, found := h.findWindow(env, id)
	if !found {
		return state.ErrMissing
	}
	curApps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(windowTargets(cur, curApps), targets) {
		return ErrBusy
	}
	if err := h.db.EndWindow(actor, action, cur, nil); err != nil {
		return err
	}
	return h.refreshWindows()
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
	h.routesMu.RLock()
	windows := h.windows
	h.routesMu.RUnlock()
	var due []state.Window
	for _, w := range windows {
		if now.Unix() >= w.Ends {
			due = append(due, w)
		}
	}
	if len(due) == 0 {
		h.mu.Unlock()
		return nil
	}
	envApps := make(map[string][]state.Application)
	for _, w := range due {
		if _, ok := envApps[w.Environment]; ok {
			continue
		}
		apps, err := h.db.Applications(w.Environment)
		if err != nil {
			h.mu.Unlock()
			return err
		}
		envApps[w.Environment] = apps
	}
	h.mu.Unlock()

	seen := make(map[string]struct{})
	var probeApps []state.Application
	for _, w := range due {
		for _, app := range windowTargets(w, envApps[w.Environment]) {
			prefix := app.Prefix()
			if _, ok := seen[prefix]; !ok {
				seen[prefix] = struct{}{}
				probeApps = append(probeApps, app)
			}
		}
	}
	health := h.HealthyBatch(ctx, probeApps)
	if ctx.Err() != nil {
		return nil
	}

	if !h.mu.TryLock() {
		return nil
	}
	defer h.mu.Unlock()
	for _, w := range due {
		if ctx.Err() != nil {
			return nil
		}
		cur, found := h.findWindow(w.Environment, w.ID)
		if !found || now.Unix() < cur.Ends {
			continue
		}
		curApps, err := h.db.Applications(cur.Environment)
		if err != nil {
			return err
		}
		targets := windowTargets(w, envApps[w.Environment])
		if !reflect.DeepEqual(windowTargets(cur, curApps), targets) {
			continue
		}
		var waiting []string
		for _, app := range targets {
			if !health[app.Prefix()] {
				waiting = append(waiting, app.Key)
			}
		}
		if cur.Waiting && len(waiting) > 0 {
			continue
		}
		action := "finished"
		if len(waiting) > 0 {
			action = "waiting"
		}
		if err = h.db.EndWindow("scheduler", action, cur, waiting); err != nil {
			return err
		}
		if err = h.refreshWindows(); err != nil {
			return err
		}
	}
	return nil
}
