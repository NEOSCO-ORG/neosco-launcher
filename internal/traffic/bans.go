package traffic

import (
	"crypto/rand"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type banKey struct{ env, app, address string }
type strikes struct {
	minute int64
	count  int
}
type bans struct {
	write    sync.Mutex
	mu       sync.RWMutex
	entries  map[banKey]state.Ban
	attempts map[banKey]strikes
}

func (e *Engine) fetchBans(now time.Time) (map[banKey]state.Ban, error) {
	list, err := e.db.RecentBans(now.Add(-24 * time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	entries := make(map[banKey]state.Ban, len(list))
	for _, b := range list {
		entries[banKey{b.Environment, b.App, b.Address}] = b
	}
	return entries, nil
}

func (e *Engine) loadBans(now time.Time) error {
	entries, err := e.fetchBans(now)
	if err != nil {
		return err
	}
	e.bans.mu.Lock()
	e.bans.entries = entries
	e.bans.mu.Unlock()
	return nil
}

func (e *Engine) blocked(k banKey, now time.Time) int64 {
	e.bans.mu.RLock()
	defer e.bans.mu.RUnlock()
	return max(0, e.bans.entries[k].Expires-now.Unix())
}

func bump(s strikes, now time.Time) strikes {
	minute := now.Unix() / 60
	if s.minute != minute {
		return strikes{minute, 1}
	}
	s.count++
	return s
}

// Call only for requests rejected by WAF enforcement. No IP-only or detection
// signal increments an address's strike counter.
func (e *Engine) strike(env, app string, ip netip.Addr, p *policy, now time.Time) string {
	if p.WAF != "block" {
		return ""
	}
	return e.recordStrike(env, app, ip, p, now)
}

// strikeRate records an opt-in app-scoped ban strike for abusive upstream error
// bursts on enforcing rate rules. Detect-only rules never call strikeRate.
func (e *Engine) strikeRate(env, app string, ip netip.Addr, p *policy, now time.Time) string {
	return e.recordStrike(env, app, ip, p, now)
}

func (e *Engine) recordStrike(env, app string, ip netip.Addr, p *policy, now time.Time) string {
	if p.BanAfter == 0 || !ip.IsValid() || e.db == nil {
		return ""
	}
	return e.strikeWithLimit(env, app, ip, p.BanAfter, p.BanMinutes, now)
}

// strikeBot increments app-scoped strikes only when bot block mode is active
// and the administrator explicitly enabled botBanAfter > 0.
func (e *Engine) strikeBot(env, app string, ip netip.Addr, p *policy, now time.Time) string {
	if p.BotMode != "block" || p.BotBanAfter == 0 || !ip.IsValid() {
		return ""
	}
	return e.strikeWithLimit(env, app, ip, p.BotBanAfter, p.BanMinutes, now)
}

func (e *Engine) strikeWithLimit(env, app string, ip netip.Addr, banAfter, banMinutes int, now time.Time) string {
	k := banKey{env, app, ip.String()}
	b := &e.bans
	b.write.Lock()
	defer b.write.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = map[banKey]state.Ban{}
	}
	if b.attempts == nil {
		b.attempts = map[banKey]strikes{}
	}
	prev, exists := b.entries[k]
	if prev.Expires > now.Unix() {
		return ""
	}
	attempt, seen := b.attempts[k]
	if !seen && len(b.attempts) >= 65536 {
		return "ban capacity reached"
	}
	attempt = bump(attempt, now)
	if attempt.count < banAfter {
		b.attempts[k] = attempt
		return ""
	}
	delete(b.attempts, k)
	if !exists && len(b.entries) >= 10000 {
		return "ban capacity reached"
	}
	level := 1
	if prev.Expires > now.Add(-24*time.Hour).Unix() {
		level = min(7, prev.Level+1)
	}
	duration := min(1440, banMinutes<<(level-1))
	next := state.Ban{ID: rand.Text(), Environment: env, App: app, Address: k.address, Level: level, Expires: now.Add(time.Duration(duration) * time.Minute).Unix()}
	b.mu.Unlock()
	err := e.db.Ban(next)
	b.mu.Lock()
	if err != nil {
		return "ban persistence failed"
	}
	b.entries[k] = next
	return "temporary ban started"
}
func (e *Engine) Blocklist(user state.Identity, now time.Time) []state.Ban {
	e.bans.mu.RLock()
	defer e.bans.mu.RUnlock()
	list := []state.Ban{}
	for _, b := range e.bans.entries {
		if user.Role(b.Environment) == "admin" && b.Expires > now.Unix() {
			list = append(list, b)
		}
	}
	slices.SortFunc(list, func(a, b state.Ban) int {
		return strings.Compare(a.Environment+"/"+a.App+"/"+a.Address, b.Environment+"/"+b.App+"/"+b.Address)
	})
	return list
}
func (e *Engine) Unban(user state.Identity, id string, now time.Time) error {
	e.bans.write.Lock()
	defer e.bans.write.Unlock()
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	for k, b := range e.bans.entries {
		if b.ID == id && user.Role(b.Environment) == "admin" && b.Expires > now.Unix() {
			e.bans.mu.Unlock()
			err := e.db.Unban(user.Username, b)
			e.bans.mu.Lock()
			if err != nil {
				return err
			}
			delete(e.bans.entries, k)
			delete(e.bans.attempts, k)
			return nil
		}
	}
	return state.ErrMissing
}

func (e *Engine) SecuritySignals(now time.Time) (map[string]bool, map[string]bool) {
	active := map[string]bool{}
	burst := map[string]bool{}
	cutoff := now.Add(-24 * time.Hour).Unix()
	e.bans.mu.Lock()
	for k, b := range e.bans.entries {
		if b.Expires <= cutoff {
			delete(e.bans.entries, k)
		} else if b.Expires > now.Unix() {
			active[scope(b.Environment, b.App)] = true
		}
	}
	for k, s := range e.bans.attempts {
		if s.minute < now.Unix()/60 {
			delete(e.bans.attempts, k)
		}
	}
	e.bans.mu.Unlock()
	if e.db != nil {
		e.db.ExpireBans(cutoff)
	}
	h := &e.history
	h.mu.Lock()
	defer h.mu.Unlock()
	curMinute := now.Truncate(time.Minute).Unix()
	includePrev := now.Unix()-curMinute < 5
	counts := map[string]int{}
	for i := range h.buckets {
		b := &h.buckets[i]
		if b.minute == 0 {
			continue
		}
		if b.minute != curMinute && !(includePrev && b.minute == curMinute-60) {
			continue
		}
		for envKey, eb := range b.envs {
			for appKey, n := range eb.wafBurst {
				key := scope(envKey, appKey)
				counts[key] += n
				if counts[key] >= 10 {
					burst[key] = true
				}
			}
		}
	}
	return active, burst
}
