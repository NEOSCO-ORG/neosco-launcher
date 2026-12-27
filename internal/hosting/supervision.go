package hosting

import (
	"context"
	"reflect"
	"runtime"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/process"
)

type healthSample struct {
	memory  memoryWindow
	process state.Process

	healthySince time.Time
}

func (h *Host) SetSupervision(actor, env, key string, p state.Supervision) error {
	unlock, ok := h.locks.tryLockApp(env, key)
	if !ok {
		return ErrBusy
	}
	defer unlock()
	if err := h.db.SetSupervision(actor, env, key, p); err != nil {
		return err
	}
	h.samplesMu.Lock()
	delete(h.samples, "/"+env+"/"+key+"/")
	h.samplesMu.Unlock()
	h.failures.Delete("/" + env + "/" + key + "/")
	return nil
}

func (h *Host) RunSupervision(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			h.supervise(ctx, time.Now())
		}
	}
}

func exited(p state.Process) bool {
	if p.PID <= 1 || p.Started <= 0 || p.Port <= 0 || p.Executable == "" {
		return false
	}
	exists, err := process.PidExists(int32(p.PID))
	return err == nil && !exists && (runtime.GOOS == "windows" && p.Job == "" || groupGone(p))
}

func (h *Host) supervise(ctx context.Context, now time.Time) {
	if h.Address == "" {
		return
	}
	apps, err := h.db.Applications("")
	if err != nil {
		return
	}
	var eligible []state.Application
	for _, a := range apps {
		if ctx.Err() != nil {
			return
		}
		p := a.Supervision
		if a.Stopping || a.Active == nil || a.Active.Kind != "process" || !p.Valid() {
			continue
		}
		scheduled, _ := h.Scheduled(a.Environment, a.Key)
		if h.Paused(a.Environment) || scheduled || a.Maintenance {
			h.failures.Delete(a.Prefix())
			h.samplesMu.Lock()
			delete(h.samples, a.Prefix())
			h.samplesMu.Unlock()
			continue
		}
		eligible = append(eligible, a)
	}
	if len(eligible) == 0 {
		return
	}
	// Probe outside the lifecycle lock. Re-read under lock before acting.
	health := h.HealthyBatch(ctx, eligible)
	if ctx.Err() != nil {
		return
	}
	for _, a := range eligible {
		if ctx.Err() != nil {
			return
		}
		p := a.Supervision
		healthy := health[a.Prefix()]
		h.liveness.observeAvailable(a.Process, healthy)
		count := h.recordProbe(a, healthy)
		if !p.Crash && !p.Unhealthy && p.MemoryMiB == 0 {
			continue
		}
		if a.SecretRevision != a.AppliedRevision || !reflect.DeepEqual(a.Desired, *a.Active) {
			h.samplesMu.Lock()
			delete(h.samples, a.Prefix())
			h.samplesMu.Unlock()
			continue
		}
		if healthy && p.MemoryMiB == 0 && a.Recovery == (state.Recovery{}) {
			continue
		}
		var rss uint64
		if p.MemoryMiB > 0 {
			rss = ResidentBytes(a.Process)
		}
		if ctx.Err() != nil {
			continue
		}
		unlock, ok := h.locks.tryLockApp(a.Environment, a.Key)
		if !ok {
			continue
		}
		err := h.evaluate(ctx, a, healthy, count, rss, now)
		unlock()
		if err != nil {
			h.db.RecordOutcome("supervisor", "process.recovery-failed", a.Environment+"/"+a.Key, state.OutcomeFailure)
		}
	}
}

func (h *Host) evaluate(ctx context.Context, a state.Application, healthy bool, count int, rss uint64, now time.Time) error {
	cur, found, err := h.db.Application(a.Environment, a.Key)
	if err != nil {
		return err
	}
	if !found || !reflect.DeepEqual(cur, a) {
		return nil
	}
	scheduled, _ := h.Scheduled(a.Environment, a.Key)
	if h.Paused(a.Environment) || scheduled || ctx.Err() != nil {
		return nil
	}
	h.routesMu.RLock()
	bootProc, held := h.manualAtBoot[a.Prefix()]
	h.routesMu.RUnlock()
	if held && bootProc == a.Process && a.Supervision.StartupMode() == "manual" {
		return nil
	}
	pending, err := h.db.Pending(a.Environment, a.Key)
	if err != nil || pending.Port != 0 {
		return err
	}
	h.samplesMu.Lock()
	sample := h.samples[a.Prefix()]
	h.samplesMu.Unlock()
	if sample.process != a.Process {
		sample = healthSample{process: a.Process}
	}
	p, r := a.Supervision, &a.Recovery
	high := sample.memory.sustained(now, rss, p)
	if p.MemoryMiB > 0 && rss != 0 && (high || sample.memory.since.IsZero()) {
		if err := h.db.Report(a.MemoryIncident(), high, now); err != nil {
			return err
		}
	}
	memoryRestart := high && p.MemoryRestart
	if healthy && !memoryRestart {
		if p.MemoryRestart && (!sample.memory.since.IsZero() || rss == 0) {
			sample.healthySince = time.Time{}
		} else if sample.healthySince.IsZero() {
			sample.healthySince = now
		}
		h.samplesMu.Lock()
		h.samples[a.Prefix()] = sample
		h.samplesMu.Unlock()
		if !sample.healthySince.IsZero() && (r.Attempts != 0 || r.Blocked) && now.Sub(sample.healthySince) >= 5*time.Minute {
			*r = state.Recovery{}
			return h.db.SaveRecovery(a, "stable")
		}
		if r.Due != 0 {
			r.Due = 0
			return h.db.SaveRecovery(a, "retry-cancelled")
		}
		return nil
	}
	sample.healthySince = time.Time{}
	h.samplesMu.Lock()
	h.samples[a.Prefix()] = sample
	h.samplesMu.Unlock()
	if r.Blocked {
		return nil
	}
	crashed := exited(a.Process)
	if crashed {
		if !p.Crash {
			return nil
		}
	} else if (!memoryRestart && (!p.Unhealthy || count < p.Failures)) || !alive(a.Process) {
		return nil
	}
	if r.Attempts >= p.Limit {
		r.Blocked = true
		r.Due = 0
		return h.db.SaveRecovery(a, "crash-loop")
	}
	if r.Due == 0 {
		r.Due = now.Unix() + int64(min(300, p.Backoff<<r.Attempts))
		return h.db.SaveRecovery(a, "retry-scheduled")
	}
	if now.Unix() < r.Due || ctx.Err() != nil {
		return nil
	}
	// A failed probe must never authorize killing an unrelated or recovered PID.
	if !crashed {
		if memoryRestart {
			if ResidentBytes(a.Process) <= uint64(p.MemoryMiB)<<20 {
				return nil
			}
		} else if available(a) {
			return nil
		}
	}
	r.Due = 0
	r.Attempts++
	action := "retry"
	if memoryRestart {
		action = "memory-retry"
	}
	if err := h.db.SaveRecovery(a, action); err != nil {
		return err
	}
	if err := h.checkLaunch(*a.Active); err != nil {
		return err
	}
	if !crashed {
		if err := h.retireCtx(ctx, a.Process, a.Supervision); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
	if !exited(a.Process) {
		return ErrIdentity
	}
	h.samplesMu.Lock()
	delete(h.samples, a.Prefix())
	h.samplesMu.Unlock()
	a.Desired = *a.Active
	if err := h.launchCtx(ctx, "supervisor", &a, nil, nil, true); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return h.activate("supervisor", a, "start")
}
