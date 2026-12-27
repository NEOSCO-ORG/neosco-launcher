package traffic

import (
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

type pathLimit struct {
	prefix string
	limit  int
}

func (p *policy) compileLimits() error {
	if len(p.PathLimits) > 64 {
		return ErrPolicy
	}
	seen := map[string]bool{}
	for _, line := range p.PathLimits {
		raw, prefix, ok := strings.Cut(line, " ")
		n, err := strconv.Atoi(raw)
		if !ok || err != nil || n < 1 || n > 1000000 || strconv.Itoa(n) != raw || len(prefix) > 256 || !strings.HasPrefix(prefix, "/") || path.Clean(prefix) != prefix || strings.ContainsAny(prefix, "\x00\t\r\n ?#\\") || seen[prefix] {
			return ErrPolicy
		}
		seen[prefix] = true
		p.limits = append(p.limits, pathLimit{prefix, n})
	}
	return nil
}
func (p *policy) matchLimit(requestPath string) pathLimit {
	var best pathLimit
	if len(p.limits) == 0 {
		return best
	}
	requestPath = path.Clean(requestPath)
	for _, r := range p.limits {
		if len(r.prefix) > len(best.prefix) && (r.prefix == "/" || requestPath == r.prefix || strings.HasPrefix(requestPath, r.prefix+"/")) {
			best = r
		}
	}
	return best
}

type bucket struct {
	scope string
	ip    netip.Addr
}
type limiter struct {
	mu     sync.Mutex
	minute int64
	counts map[bucket]int
}

// Check both counters under one lock. A rejected request cannot consume the
// other quota. The client sees the counter with the least remaining capacity.
func (l *limiter) charge(w http.ResponseWriter, p *policy, ip netip.Addr, now time.Time, app, requestPath string) string {
	route := p.matchLimit(requestPath)
	if p.PerMinute == 0 && route.limit == 0 {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := now.Unix() / 60
	if l.counts == nil || minute != l.minute {
		l.minute = minute
		l.counts = map[bucket]int{}
	}
	quotas := [2]struct {
		key   bucket
		limit int
	}{
		{bucket{p.rateScope, ip}, p.PerMinute},
		{bucket{app + ":" + route.prefix, ip}, route.limit},
	}
	field := "perMinute"
	limit, remaining, needed := 0, 0, 0
	for i, q := range quotas {
		if q.limit == 0 {
			continue
		}
		used, exists := l.counts[q.key]
		if !exists {
			needed++
		}
		left := q.limit - used
		if limit == 0 || left < remaining {
			limit, remaining = q.limit, left
			if i == 1 {
				field = "pathLimits"
			}
		}
	}
	accept := remaining > 0 && len(l.counts)+needed <= 65536
	if accept {
		for _, q := range quotas {
			if q.limit > 0 {
				l.counts[q.key]++
			}
		}
		remaining--
	} else {
		remaining = 0
	}
	seconds := strconv.FormatInt(60-now.Unix()%60, 10)
	w.Header().Set("RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(remaining))
	w.Header().Set("RateLimit-Reset", seconds)
	if !accept {
		w.Header().Set("Retry-After", seconds)
	}
	if !accept {
		return field
	}
	return ""
}

// chargeBot enforces the stricter per-IP minute quota for clients flagged by
// the bot stage in throttle mode (or non-HTML fallback from challenge mode).
func (l *limiter) chargeBot(w http.ResponseWriter, p *policy, ip netip.Addr, now time.Time, app string) bool {
	if p.BotThrottlePerMinute <= 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := now.Unix() / 60
	if l.counts == nil || minute != l.minute {
		l.minute = minute
		l.counts = map[bucket]int{}
	}
	key := bucket{"bot:" + app, ip}
	used, exists := l.counts[key]
	remaining := p.BotThrottlePerMinute - used
	needed := 0
	if !exists {
		needed = 1
	}
	accept := remaining > 0 && len(l.counts)+needed <= 65536
	if accept {
		l.counts[key]++
		remaining--
	} else {
		remaining = 0
	}
	seconds := strconv.FormatInt(60-now.Unix()%60, 10)
	if w != nil {
		w.Header().Set("RateLimit-Limit", strconv.Itoa(p.BotThrottlePerMinute))
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(remaining))
		w.Header().Set("RateLimit-Reset", seconds)
		if !accept {
			w.Header().Set("Retry-After", seconds)
		}
	}
	return !accept
}
