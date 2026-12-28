package traffic

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func validateBrowser(s Settings) error {
	if s.InFlight < 0 || s.InFlight > 65536 || s.ReadSeconds < 1 || s.ReadSeconds > 3600 || s.HeaderBytes < 256 || s.HeaderBytes > 32768 {
		return ErrPolicy
	}
	for _, origin := range s.Origins {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.Contains(origin, "*") || u.Scheme+"://"+u.Host != origin {
			return ErrPolicy
		}
	}
	return nil
}

type concurrency struct {
	active sync.Map // map[string]*atomic.Int64
}

func (c *concurrency) counterFor(key string) *atomic.Int64 {
	if v, ok := c.active.Load(key); ok {
		return v.(*atomic.Int64)
	}
	v, _ := c.active.LoadOrStore(key, &atomic.Int64{})
	return v.(*atomic.Int64)
}

func (c *concurrency) reserve(key string, limit int) bool {
	if limit <= 0 {
		return true
	}
	ctr := c.counterFor(key)
	for {
		cur := ctr.Load()
		if cur >= int64(limit) {
			return false
		}
		if ctr.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (c *concurrency) release(key string) {
	v, ok := c.active.Load(key)
	if !ok {
		return
	}
	ctr := v.(*atomic.Int64)
	for {
		cur := ctr.Load()
		if cur <= 0 {
			return
		}
		if ctr.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

type Admission struct {
	engine      *Engine
	key         string
	env         string
	app         string
	ip          netip.Addr
	method      string
	path        string
	host        string
	policy      *policy
	rateTargets []chargedTarget
	reserved    bool
	closed      atomic.Bool
	observed    atomic.Bool
}

func (a *Admission) Close() {
	if a.reserved && a.closed.CompareAndSwap(false, true) {
		a.engine.concurrent.release(a.key)
	}
}

// ObserveStatus applies token penalties and opt-in app-scoped ban strikes when
// an upstream response returns 401, 403, or 404. Upstream 5xx responses are
// ignored so backend outages never drain user quotas or trigger bans. It is
// safe to call from both proxy ModifyResponse and serveApplication; only the
// first call acts.
func (a *Admission) ObserveStatus(status int) {
	if a == nil || a.engine == nil || a.policy == nil {
		return
	}
	if !a.observed.CompareAndSwap(false, true) {
		return
	}
	penalty := 0
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		penalty = 2
	case http.StatusNotFound:
		penalty = 1
	default:
		return
	}
	if contains(a.policy.exempt, a.ip) || len(a.rateTargets) == 0 {
		return
	}
	target, ok := selectPenaltyTarget(a.rateTargets)
	if !ok {
		return
	}
	now := time.Now()
	if !a.engine.rates.penalizeTarget(target, penalty, now) {
		return
	}
	ev := Event{
		Environment: a.env,
		App:         a.app,
		Stage:       "rate",
		Source:      a.policy.source(target.field),
		Action:      "detected",
		Reason:      fmt.Sprintf("upstream %d penalty (%s)", status, target.ruleID),
		Method:      a.method,
		Path:        a.path,
		Host:        a.host,
		Status:      status,
		Matches:     []Match{{ID: target.ruleID, Target: target.field, Action: "detect"}},
	}
	attr := banAttribution{
		ruleID: target.ruleID,
		reason: fmt.Sprintf("upstream %d penalty", status),
	}
	if outcome := a.engine.strikeRate(a.env, a.app, a.ip, a.policy, now, attr); outcome != "" {
		ev.Action = "blocked"
		ev.Reason = outcome
		ev.Matches[0].Action = "block"
	}
	a.engine.history.record(ev, a.ip, now)
}

// Keep an upstream response from broadening a launcher-managed browser
// policy. Do not touch application cookies or authentication.
func (a *Admission) ModifyResponse(res *http.Response) error {
	a.ObserveStatus(res.StatusCode)
	for name := range res.Header {
		if a.policy.ManageCORS && strings.HasPrefix(strings.ToLower(name), "access-control-") {
			res.Header.Del(name)
		}
	}
	res.Header.Del("X-Content-Type-Options")
	if a.policy.BrowserHeaders {
		res.Header.Del("Referrer-Policy")
		res.Header.Del("X-Frame-Options")
	}
	return nil
}

func headerSize(r *http.Request) int {
	size := len(r.Host) + 8
	for k, values := range r.Header {
		for _, value := range values {
			size += len(k) + len(value) + 4
		}
	}
	return size
}
func (p *policy) prepare(w http.ResponseWriter, r *http.Request) {
	if p.BrowserHeaders {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if r.Body != nil && r.Body != http.NoBody {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Duration(p.ReadSeconds) * time.Second))
	}
	if p.ManageCORS {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); len(r.Header.Values("Origin")) == 1 && slices.Contains(p.Origins, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
	}
}
func (p *policy) preflight(r *http.Request) bool {
	return p.ManageCORS && r.Method == "OPTIONS" && r.Header.Get("Access-Control-Request-Method") != ""
}
func (p *policy) permitPreflight(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Add("Vary", "Access-Control-Request-Method, Access-Control-Request-Headers")
	if w.Header().Get("Access-Control-Allow-Origin") == "" || len(r.Header.Values("Access-Control-Request-Method")) != 1 {
		return false
	}
	requested := r.Header.Get("Access-Control-Request-Method")
	if !method.MatchString(requested) || len(p.Methods) == 0 && !slices.Contains([]string{"GET", "HEAD", "POST"}, requested) {
		return false
	}
	for _, line := range r.Header.Values("Access-Control-Request-Headers") {
		for _, header := range strings.Split(line, ",") {
			if !slices.Contains([]string{"accept", "content-type", "authorization"}, strings.ToLower(strings.TrimSpace(header))) {
				return false
			}
		}
	}
	w.Header().Set("Access-Control-Allow-Methods", requested)
	w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization")
	return true
}

func (a *Admission) BypassesWindow(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && contains(a.policy.bypass, peer.Addr().Unmap())
}
