package hosting

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/sync/singleflight"
)

const defaultAdoptedLivenessTTL = time.Second

type adoptedLiveness struct {
	alive     bool
	expiresAt time.Time
}

// livenessTracker tracks liveness of managed processes without per-request OS
// inspection on the HTTP proxy hot path. Processes spawned by this Host are
// tracked via an atomic flag cleared immediately when cmd.Wait returns.
// Adopted processes (not spawned by this Host) are verified through a
// singleflight-coalesced short-TTL cache keyed by state.Process.
type livenessTracker struct {
	spawned sync.Map // map[state.Process]*atomic.Bool

	mu      sync.RWMutex
	adopted map[state.Process]adoptedLiveness
	gen     uint64
	group   singleflight.Group

	ttl time.Duration
	now func() time.Time
}

func (t *livenessTracker) ttlDuration() time.Duration {
	if t.ttl > 0 {
		return t.ttl
	}
	return defaultAdoptedLivenessTTL
}

func (t *livenessTracker) currentTime() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *livenessTracker) trackSpawned(p state.Process, live *atomic.Bool) {
	if p.PID <= 0 || live == nil {
		return
	}
	t.spawned.Store(p, live)
	t.invalidateAdopted(p)
}

func (t *livenessTracker) forgetSpawned(p state.Process) {
	if p.PID <= 0 {
		return
	}
	t.spawned.Delete(p)
}

func (t *livenessTracker) invalidateAdopted(p state.Process) {
	if p.PID <= 0 {
		return
	}
	t.mu.Lock()
	t.gen++
	delete(t.adopted, p)
	t.mu.Unlock()
	t.group.Forget(processKey(p))
}

func (t *livenessTracker) observeAvailable(p state.Process, healthy bool) {
	if p.PID <= 0 {
		return
	}
	if _, ok := t.spawned.Load(p); ok {
		return
	}
	if healthy {
		expiresAt := t.currentTime().Add(t.ttlDuration())
		t.mu.Lock()
		if t.adopted == nil {
			t.adopted = make(map[state.Process]adoptedLiveness)
		}
		t.adopted[p] = adoptedLiveness{alive: true, expiresAt: expiresAt}
		t.mu.Unlock()
		return
	}
	t.invalidateAdopted(p)
}

func (t *livenessTracker) alive(p state.Process) bool {
	if p.PID <= 0 {
		return false
	}
	if v, ok := t.spawned.Load(p); ok {
		return v.(*atomic.Bool).Load()
	}
	now := t.currentTime()
	t.mu.RLock()
	entry, ok := t.adopted[p]
	t.mu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.alive
	}
	v, _, _ := t.group.Do(processKey(p), func() (any, error) {
		now := t.currentTime()
		t.mu.RLock()
		entry, ok := t.adopted[p]
		gen := t.gen
		t.mu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			return entry.alive, nil
		}
		okAlive := alive(p)
		expiresAt := t.currentTime().Add(t.ttlDuration())
		t.mu.Lock()
		if t.gen == gen {
			if t.adopted == nil {
				t.adopted = make(map[state.Process]adoptedLiveness)
			}
			t.adopted[p] = adoptedLiveness{alive: okAlive, expiresAt: expiresAt}
		}
		t.mu.Unlock()
		return okAlive, nil
	})
	return v.(bool)
}

func processKey(p state.Process) string {
	var b strings.Builder
	b.Grow(len(p.Executable) + len(p.Job) + 48)
	b.WriteString(strconv.Itoa(p.PID))
	b.WriteByte(0)
	b.WriteString(strconv.FormatInt(p.Started, 10))
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(p.Port))
	b.WriteByte(0)
	b.WriteString(p.Executable)
	b.WriteByte(0)
	b.WriteString(p.Job)
	return b.String()
}
