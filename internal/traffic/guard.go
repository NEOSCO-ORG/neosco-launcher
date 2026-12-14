package traffic

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func contains(ranges []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range ranges {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Walk from the peer towards the client. Ignore the untrusted part of the chain.
func (p *policy) client(peer, forwarded string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(peer)
	if err != nil {
		return ip, false
	}
	ip = ip.Unmap()
	if !contains(p.trusted, ip) {
		return ip, !p.RequireProxy
	}
	if forwarded == "" {
		return ip, !p.RequireProxy
	}
	chain := strings.Split(forwarded, ",")
	if len(chain) > 32 {
		return ip, false
	}
	for i := len(chain) - 1; i >= 0 && contains(p.trusted, ip); i-- {
		ip, err = netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil || ip.Zone() != "" {
			return ip, false
		}
		ip = ip.Unmap()
	}
	return ip, true
}
func (p *policy) admit(peer, forwarded, method, path string, urlSize int, bodySize int64) (netip.Addr, string) {
	ip, ok := p.client(peer, forwarded)
	switch {
	case p.Invalid:
		return ip, "invalid policy"
	case !ok:
		return ip, "untrusted proxy"
	case urlSize > p.URLBytes:
		return ip, "URL limit"
	case p.BodyBytes > 0 && bodySize > p.BodyBytes:
		return ip, "body limit"
	case p.BodyBytes > 0 && bodySize < 0:
		return ip, "length required"
	case contains(p.deny, ip) || len(p.allow) > 0 && !contains(p.allow, ip):
		return ip, "address restriction"
	case len(p.Methods) > 0 && !slices.Contains(p.Methods, method):
		return ip, "method restriction"
	}
	for _, match := range p.paths {
		if match(path) {
			return ip, "path restriction"
		}
	}
	return ip, "allowed"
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

func (l *limiter) take(w http.ResponseWriter, p *policy, ip netip.Addr, now time.Time) bool {
	if p.PerMinute == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := now.Unix() / 60
	if l.counts == nil || minute != l.minute {
		l.minute = minute
		l.counts = map[bucket]int{}
	}
	k := bucket{p.rateScope, ip}
	used, ok := l.counts[k]
	accept := used < p.PerMinute && (ok || len(l.counts) < 65536)
	if accept {
		used++
		l.counts[k] = used
	} else {
		used = p.PerMinute
	}
	seconds := strconv.FormatInt(60-now.Unix()%60, 10)
	w.Header().Set("RateLimit-Limit", strconv.Itoa(p.PerMinute))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(p.PerMinute-used))
	w.Header().Set("RateLimit-Reset", seconds)
	if !accept {
		w.Header().Set("Retry-After", seconds)
	}
	return accept
}
func (e *Engine) Allow(w http.ResponseWriter, r *http.Request, env, app, rest string) bool {
	p := e.lookup(env, app)
	peer, port, _ := net.SplitHostPort(r.RemoteAddr)
	ip, decision := p.admit(peer, strings.Join(r.Header.Values("X-Forwarded-For"), ","), r.Method, "/"+rest, len(r.URL.RequestURI()), r.ContentLength)
	if ip.IsValid() && decision != "untrusted proxy" && decision != "invalid policy" {
		if remaining := e.blocked(banKey{env, app, ip.String()}, time.Now()); remaining > 0 {
			decision = "temporary ban"
			w.Header().Set("Retry-After", strconv.FormatInt(remaining, 10))
		}
	}
	event := Event{Environment: env, App: app, Action: "blocked", Reason: decision}
	defer func() { e.history.record(event, ip, time.Now()) }()
	code := http.StatusForbidden
	switch decision {
	case "invalid policy":
		code = 503
	case "URL limit":
		code = 414
	case "body limit":
		code = 413
	case "length required":
		code = 411
	case "method restriction":
		code = 405
		w.Header().Set("Allow", strings.Join(p.Methods, ", "))
	case "allowed":
		if e.rates.take(w, p, ip, time.Now()) {
			if p.WAF != "off" && !slices.Contains(p.Exclude, "/"+rest) {
				event.Matches, event.Score = p.inspect("/"+rest, r.URL.RawQuery, bodyPrefix(r))
				if event.Score > 0 {
					event.Threshold = p.Threshold
					event.Reason = "WAF match"
					if event.Score >= p.Threshold && p.WAF == "block" {
						if outcome := e.strike(env, app, ip, p, time.Now()); outcome != "" {
							event.Reason = outcome
						}
						break
					}
				}
			}
			event.Action = "allowed"
			if event.Score >= p.Threshold {
				event.Action = "detected"
			}
			r.RemoteAddr = net.JoinHostPort(ip.String(), port)
			for _, name := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Prefix"} {
				r.Header.Del(name)
			}
			return true
		}
		code = 429
		event.Reason = "rate limit"
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(code), code)
	return false
}
