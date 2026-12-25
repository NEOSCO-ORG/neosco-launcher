package hosting

import (
	"reflect"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// Restart never applies pending grants or settings and never consults a
// release source. A new version still requires deployment approval.
func (h *Host) Restart(actor, env, key string, downtime bool) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	apps, err := h.db.Applications(env)
	if err != nil {
		return err
	}
	for _, a := range apps {
		if a.Key != key {
			continue
		}
		if h.Paused(env) || h.Address == "" || a.Stopping || a.Active == nil || a.Active.Kind != "process" ||
			a.SecretRevision != a.AppliedRevision || !reflect.DeepEqual(a.Desired, *a.Active) {
			return ErrAction
		}
		if err := h.checkLaunch(*a.Active); err != nil {
			return err
		}
		if err := h.reconcile(a); err != nil {
			return err
		}
		running := alive(a.Process)
		if !running && !exited(a.Process) {
			return ErrIdentity
		}
		if !a.Active.CanOverlap() && !downtime {
			return ErrDowntime
		}
		if err := h.db.Record(actor, "application.restart", env+"/"+key); err != nil {
			return err
		}
		if running && a.Active.CanOverlap() {
			if err := h.start(actor, &a, nil, nil); err != nil {
				return err
			}
			return h.activate(actor, a, "reload")
		}
		hold := a.Maintenance
		if err := h.db.BeginStop(actor, a); err != nil {
			return err
		}
		a.Stopping = true
		if err := h.activate(actor, a, "stopping"); err != nil {
			return err
		}
		a.Maintenance = true
		if err := h.finishStop(actor, &a); err != nil {
			return err
		}
		if err := h.activate(actor, a, "stop"); err != nil {
			return err
		}
		a.Maintenance = hold
		if err := h.start(actor, &a, nil, nil); err != nil {
			return err
		}
		return h.activate(actor, a, "start")
	}
	return state.ErrMissing
}
