package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultExactCap = 4096

var (
	headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	cookieNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type pathLimit struct {
	prefix string
	limit  int
}

// RateRule defines a token-bucket rate limiting rule with configurable window,
// burst, method/path matching, key selector, and enforcement action.
type RateRule struct {
	ID            string   `json:"id,omitempty"`
	PathPrefix    string   `json:"pathPrefix,omitempty"`
	Methods       []string `json:"methods,omitempty"`
	Rate          int      `json:"rate"`
	Burst         int      `json:"burst,omitempty"`
	WindowSeconds int      `json:"windowSeconds,omitempty"`
	KeyBy         string   `json:"keyBy,omitempty"`
	Action        string   `json:"action,omitempty"`
}

func rateRuleEqual(a, b RateRule) bool {
	return a.ID == b.ID &&
		a.PathPrefix == b.PathPrefix &&
		slices.Equal(a.Methods, b.Methods) &&
		a.Rate == b.Rate &&
		a.Burst == b.Burst &&
		a.WindowSeconds == b.WindowSeconds &&
		a.KeyBy == b.KeyBy &&
		a.Action == b.Action
}

type compiledRateRule struct {
	id            string
	pathPrefix    string
	methods       []string
	rate          float64 // tokens per second
	limit         int
	burst         int
	windowSeconds int
	keyKind       string // "ip", "ip+method", "header", "cookie"
	keyName       string
	action        string // "off", "detect", "challenge", "block"
}

func validPathPrefix(prefix string) bool {
	return len(prefix) > 0 &&
		len(prefix) <= 256 &&
		strings.HasPrefix(prefix, "/") &&
		path.Clean(prefix) == prefix &&
		!strings.ContainsAny(prefix, "\x00\t\r\n ?#\\")
}

func pathPrefixMatch(prefix, cleanPath string) bool {
	return prefix == "/" || cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/")
}

func (p *policy) compileLimits() error {
	if len(p.PathLimits) > 64 {
		return ErrPolicy
	}
	seen := map[string]bool{}
	for _, line := range p.PathLimits {
		raw, prefix, ok := strings.Cut(line, " ")
		n, err := strconv.Atoi(raw)
		if !ok || err != nil || n < 1 || n > 1000000 || strconv.Itoa(n) != raw || !validPathPrefix(prefix) || seen[prefix] {
			return ErrPolicy
		}
		seen[prefix] = true
		p.limits = append(p.limits, pathLimit{prefix, n})
	}
	return p.compileRateRules()
}

func (p *policy) compileRateRules() error {
	if len(p.RateRules) > 64 {
		return ErrPolicy
	}
	seenIDs := map[string]bool{}
	for _, r := range p.RateRules {
		if r.ID != "" {
			if !idPattern.MatchString(r.ID) || seenIDs[r.ID] {
				return ErrPolicy
			}
			seenIDs[r.ID] = true
		}
	}
	for i, r := range p.RateRules {
		if r.Rate < 1 || r.Rate > 1000000 {
			return ErrPolicy
		}
		if r.Burst < 0 || r.Burst > 1000000 {
			return ErrPolicy
		}
		if r.WindowSeconds < 0 || r.WindowSeconds > 86400 {
			return ErrPolicy
		}
		prefix := r.PathPrefix
		if prefix == "" {
			prefix = "/"
		} else if !validPathPrefix(prefix) {
			return ErrPolicy
		}
		for _, m := range r.Methods {
			if !method.MatchString(m) {
				return ErrPolicy
			}
		}
		keyBy := r.KeyBy
		if keyBy == "" {
			keyBy = "ip"
		}
		keyKind, keyName := "", ""
		switch {
		case keyBy == "ip":
			keyKind = "ip"
		case keyBy == "ip+method":
			keyKind = "ip+method"
		case strings.HasPrefix(keyBy, "header:"):
			keyKind = "header"
			keyName = strings.TrimPrefix(keyBy, "header:")
			if !headerNamePattern.MatchString(keyName) {
				return ErrPolicy
			}
		case strings.HasPrefix(keyBy, "cookie:"):
			keyKind = "cookie"
			keyName = strings.TrimPrefix(keyBy, "cookie:")
			if !cookieNamePattern.MatchString(keyName) {
				return ErrPolicy
			}
		default:
			return ErrPolicy
		}
		action := r.Action
		if action == "" {
			action = "block"
		}
		if !slices.Contains([]string{"off", "detect", "challenge", "block"}, action) {
			return ErrPolicy
		}
		window := r.WindowSeconds
		if window == 0 {
			window = 60
		}
		burst := r.Burst
		if burst == 0 {
			burst = r.Rate
		}
		id := r.ID
		if id == "" {
			for n := i + 1; ; n++ {
				cand := "rule-" + strconv.Itoa(n)
				if !seenIDs[cand] {
					id = cand
					seenIDs[cand] = true
					break
				}
			}
		}
		p.rateRules = append(p.rateRules, compiledRateRule{
			id:            id,
			pathPrefix:    prefix,
			methods:       slices.Clone(r.Methods),
			rate:          float64(r.Rate) / float64(window),
			limit:         r.Rate,
			burst:         burst,
			windowSeconds: window,
			keyKind:       keyKind,
			keyName:       keyName,
			action:        action,
		})
	}
	return nil
}

func (p *policy) hasChallengeRule() bool {
	for _, r := range p.rateRules {
		if r.action == "challenge" {
			return true
		}
	}
	return false
}

func (p *policy) matchLimit(requestPath string) pathLimit {
	var best pathLimit
	if len(p.limits) == 0 {
		return best
	}
	requestPath = path.Clean(requestPath)
	for _, r := range p.limits {
		if len(r.prefix) > len(best.prefix) && pathPrefixMatch(r.prefix, requestPath) {
			best = r
		}
	}
	return best
}

func (p *policy) matchRateRules(verb, requestPath string) []compiledRateRule {
	if len(p.rateRules) == 0 {
		return nil
	}
	cleanPath := path.Clean(requestPath)
	var matched []compiledRateRule
	for _, r := range p.rateRules {
		if r.action == "off" {
			continue
		}
		if !pathPrefixMatch(r.pathPrefix, cleanPath) {
			continue
		}
		if len(r.methods) > 0 && verb != "" && !slices.Contains(r.methods, verb) {
			continue
		}
		matched = append(matched, r)
	}
	return matched
}

type dailySecret struct {
	mu   sync.Mutex
	day  int64
	key  [32]byte
	init bool
}

func (d *dailySecret) hash(scopeKey, kind, raw string, now time.Time) string {
	d.mu.Lock()
	day := now.Unix() / 86400
	if !d.init || day != d.day {
		_, _ = rand.Read(d.key[:])
		d.day = day
		d.init = true
	}
	key := d.key
	d.mu.Unlock()

	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(scopeKey))
	mac.Write([]byte{0})
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type scopeTable struct {
	mu        sync.Mutex
	exact     map[string]*tokenBucket
	cms       *countMinSketch
	lastSweep time.Time
}

type botBucket struct {
	scope string
	ip    netip.Addr
}

type limiter struct {
	mu        sync.Mutex
	scopes    map[string]*scopeTable
	exactCap  int
	secret    dailySecret
	botMinute int64
	botCounts map[botBucket]int
}

func (l *limiter) cap() int {
	if l.exactCap > 0 {
		return l.exactCap
	}
	return defaultExactCap
}

func (l *limiter) tableFor(scopeKey string) *scopeTable {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.scopes == nil {
		l.scopes = map[string]*scopeTable{}
	}
	t := l.scopes[scopeKey]
	if t == nil {
		t = &scopeTable{exact: map[string]*tokenBucket{}}
		l.scopes[scopeKey] = t
	}
	return t
}

func (l *limiter) clientKeyHash(appScope string, ip netip.Addr, now time.Time) string {
	return l.secret.hash(appScope, "client-ip", ip.String(), now)
}

func (l *limiter) extractKey(r *http.Request, ip netip.Addr, verb string, rule compiledRateRule, appScope string, now time.Time) string {
	switch rule.keyKind {
	case "ip+method":
		return "ipm:" + ip.String() + "|" + verb
	case "header":
		if r != nil {
			if val := strings.TrimSpace(r.Header.Get(rule.keyName)); val != "" {
				return "hdr:" + rule.keyName + ":" + l.secret.hash(appScope, "header:"+rule.keyName, val, now)
			}
		}
		return "ip:" + ip.String()
	case "cookie":
		if r != nil {
			if c, err := r.Cookie(rule.keyName); err == nil && c.Value != "" {
				return "ck:" + rule.keyName + ":" + l.secret.hash(appScope, "cookie:"+rule.keyName, c.Value, now)
			}
		}
		return "ip:" + ip.String()
	default:
		return "ip:" + ip.String()
	}
}

type rateQuota struct {
	scope         string
	key           string
	field         string
	action        string
	rate          float64
	limit         int
	burst         int
	windowSeconds int
	cleared       bool
}

type chargedTarget struct {
	scope         string
	key           string
	field         string
	rate          float64
	burst         int
	windowSeconds int
}

type rateOutcome struct {
	action  string // "", "detect", "challenge", "block"
	field   string
	targets []chargedTarget
}

type ratePeek struct {
	configured  bool
	action      string // "", "detect", "challenge", "block"
	blocked     string
	field       string
	limit       int
	remaining   int
	reset       int64
	matched     pathLimit
	matchedRule compiledRateRule
}

type botPeek struct {
	limit     int
	remaining int
	reset     int64
	exceeded  bool
}

func (p *policy) formatMatchedLimit(verb, requestPath string) string {
	var parts []string
	if rule := p.matchLimit(requestPath); rule.limit > 0 {
		parts = append(parts, fmt.Sprintf("%s · %d requests per minute per address on each application", rule.prefix, rule.limit))
	}
	for _, r := range p.matchRateRules(verb, requestPath) {
		parts = append(parts, fmt.Sprintf("%s (%s) · %d per %ds (burst %d, %s)", r.id, r.pathPrefix, r.limit, r.windowSeconds, r.burst, r.action))
	}
	return strings.Join(parts, "; ")
}

func (t *scopeTable) sweepIdle(now time.Time, rate float64, burst float64) {
	if !t.lastSweep.IsZero() && now.Sub(t.lastSweep) < 10*time.Second {
		return
	}
	t.lastSweep = now
	for k, b := range t.exact {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 && b.tokens+elapsed*rate >= burst {
			delete(t.exact, k)
		}
	}
}

func cmsHalfLife(windowSeconds int) time.Duration {
	half := max(1, windowSeconds/2)
	return time.Duration(half) * time.Second
}

// evaluateRate checks all applicable quotas (perMinute, pathLimits, and rateRules)
// atomically across per-scope token buckets with Count-Min Sketch overflow.
func (l *limiter) evaluateRate(
	w http.ResponseWriter,
	r *http.Request,
	p *policy,
	ip netip.Addr,
	verb string,
	now time.Time,
	app string,
	requestPath string,
	cleared bool,
) rateOutcome {
	route := p.matchLimit(requestPath)
	rules := p.matchRateRules(verb, requestPath)
	if p.PerMinute == 0 && route.limit == 0 && len(rules) == 0 {
		return rateOutcome{}
	}

	quotas := make([]rateQuota, 0, 2+len(rules))
	if p.PerMinute > 0 {
		quotas = append(quotas, rateQuota{
			scope:         p.rateScope,
			key:           "ip:" + ip.String(),
			field:         "perMinute",
			action:        "block",
			rate:          float64(p.PerMinute) / 60.0,
			limit:         p.PerMinute,
			burst:         p.PerMinute,
			windowSeconds: 60,
		})
	}
	if route.limit > 0 {
		quotas = append(quotas, rateQuota{
			scope:         app + ":" + route.prefix,
			key:           "ip:" + ip.String(),
			field:         "pathLimits",
			action:        "block",
			rate:          float64(route.limit) / 60.0,
			limit:         route.limit,
			burst:         route.limit,
			windowSeconds: 60,
		})
	}
	for _, rule := range rules {
		quotas = append(quotas, rateQuota{
			scope:         app + ":rule:" + rule.id,
			key:           l.extractKey(r, ip, verb, rule, app, now),
			field:         "rateRules",
			action:        rule.action,
			rate:          rule.rate,
			limit:         rule.limit,
			burst:         rule.burst,
			windowSeconds: rule.windowSeconds,
			cleared:       rule.action == "challenge" && cleared,
		})
	}

	// Acquire all involved scopeTable locks in sorted scope order to prevent deadlocks.
	uniqueScopes := make([]string, 0, len(quotas))
	for _, q := range quotas {
		if !slices.Contains(uniqueScopes, q.scope) {
			uniqueScopes = append(uniqueScopes, q.scope)
		}
	}
	slices.Sort(uniqueScopes)
	tables := make(map[string]*scopeTable, len(uniqueScopes))
	for _, sc := range uniqueScopes {
		t := l.tableFor(sc)
		t.mu.Lock()
		tables[sc] = t
	}
	defer func() {
		for i := len(uniqueScopes) - 1; i >= 0; i-- {
			tables[uniqueScopes[i]].mu.Unlock()
		}
	}()

	exactCap := l.cap()

	type checkState struct {
		table     *scopeTable
		useCMS    bool
		tokens    float64
		allowed   bool
		remaining int
		resetSec  int64
		retrySec  int64
	}
	states := make([]checkState, len(quotas))

	var outcome rateOutcome
	breachIdx := -1
	breachPriority := 0 // 1=detect, 2=challenge, 3=block

	for i, q := range quotas {
		t := tables[q.scope]
		burstF := float64(q.burst)
		st := checkState{table: t}

		b, exists := t.exact[q.key]
		if !exists && len(t.exact) >= exactCap {
			t.sweepIdle(now, q.rate, burstF)
		}
		if exists || len(t.exact) < exactCap {
			var cur float64
			if exists {
				elapsed := max(0.0, now.Sub(b.last).Seconds())
				cur = min(burstF, b.tokens+elapsed*q.rate)
			} else {
				cur = burstF
			}
			st.tokens = cur
			if cur >= 1.0 {
				st.allowed = true
				after := cur - 1.0
				st.remaining = int(math.Floor(max(0, after)))
				if after >= burstF {
					st.resetSec = 0
				} else {
					st.resetSec = max(1, int64(math.Ceil((burstF-after)/q.rate)))
				}
			} else {
				st.allowed = false
				st.remaining = 0
				st.retrySec = max(1, int64(math.Ceil((1.0-cur)/q.rate)))
				st.resetSec = st.retrySec
			}
		} else {
			// Exact table full: overflow to per-scope Count-Min Sketch (never fail closed).
			st.useCMS = true
			if t.cms == nil {
				t.cms = newCountMinSketch(now)
			}
			hl := cmsHalfLife(q.windowSeconds)
			t.cms.decay(now, hl)
			est := t.cms.estimate(q.key)
			limitU32 := uint32(q.burst)
			if est < limitU32 {
				st.allowed = true
				st.remaining = int(limitU32 - est - 1)
				st.resetSec = t.cms.nextDecaySeconds(now, hl)
			} else {
				st.allowed = false
				st.remaining = 0
				st.retrySec = t.cms.nextDecaySeconds(now, hl)
				st.resetSec = st.retrySec
			}
		}

		states[i] = st

		if !st.allowed && !q.cleared {
			prio := 0
			switch q.action {
			case "block":
				prio = 3
			case "challenge":
				prio = 2
			case "detect":
				prio = 1
			}
			if prio > breachPriority {
				breachPriority = prio
				breachIdx = i
				outcome.action = q.action
				outcome.field = q.field
			}
		}
	}

	// Commit token consumption only if not blocked/challenged.
	rejected := outcome.action == "block" || outcome.action == "challenge"
	if !rejected {
		for i, q := range quotas {
			st := states[i]
			if !st.allowed {
				continue
			}
			if st.useCMS {
				st.table.cms.add(q.key, 1)
			} else {
				b := st.table.exact[q.key]
				if b == nil {
					b = &tokenBucket{}
					st.table.exact[q.key] = b
				}
				b.tokens = st.tokens - 1.0
				b.last = now
			}
		}
	}

	// Collect active (non-detect) targets for post-response status penalty tracking.
	for _, q := range quotas {
		if q.action == "block" || q.action == "challenge" {
			outcome.targets = append(outcome.targets, chargedTarget{
				scope:         q.scope,
				key:           q.key,
				field:         q.field,
				rate:          q.rate,
				burst:         q.burst,
				windowSeconds: q.windowSeconds,
			})
		}
	}

	// Choose the most constrained quota for standard RateLimit-* response headers.
	headerIdx := breachIdx
	if headerIdx < 0 {
		for i := range quotas {
			if headerIdx < 0 || states[i].remaining < states[headerIdx].remaining {
				headerIdx = i
			}
		}
	}
	if headerIdx >= 0 && w != nil {
		q := quotas[headerIdx]
		st := states[headerIdx]
		w.Header().Set("RateLimit-Limit", strconv.Itoa(q.limit))
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(max(0, st.remaining)))
		w.Header().Set("RateLimit-Reset", strconv.FormatInt(max(0, st.resetSec), 10))
		if rejected {
			w.Header().Set("Retry-After", strconv.FormatInt(max(1, st.retrySec), 10))
		}
	}

	return outcome
}

// penalize drains extra penalty tokens from active rate targets after upstream
// 401/403/404/5xx errors. Returns true if any target is now exhausted.
func (l *limiter) penalize(targets []chargedTarget, penalty int, now time.Time) bool {
	if penalty <= 0 || len(targets) == 0 {
		return false
	}
	exhausted := false
	for _, target := range targets {
		t := l.tableFor(target.scope)
		t.mu.Lock()
		burstF := float64(target.burst)
		if b, ok := t.exact[target.key]; ok {
			elapsed := max(0.0, now.Sub(b.last).Seconds())
			cur := min(burstF, b.tokens+elapsed*target.rate)
			cur = max(-burstF, cur-float64(penalty))
			b.tokens = cur
			b.last = now
			if cur < 1.0 {
				exhausted = true
			}
		} else if t.cms != nil {
			hl := cmsHalfLife(target.windowSeconds)
			t.cms.decay(now, hl)
			est := t.cms.add(target.key, uint32(penalty))
			if est >= uint32(target.burst) {
				exhausted = true
			}
		} else if len(t.exact) < l.cap() {
			cur := max(-burstF, burstF-float64(penalty))
			t.exact[target.key] = &tokenBucket{tokens: cur, last: now}
			if cur < 1.0 {
				exhausted = true
			}
		}
		t.mu.Unlock()
	}
	return exhausted
}

// charge preserves the legacy direct call signature used by unit tests.
func (l *limiter) charge(w http.ResponseWriter, p *policy, ip netip.Addr, now time.Time, app, requestPath string) string {
	out := l.evaluateRate(w, nil, p, ip, "", now, app, requestPath, false)
	if out.action == "block" || out.action == "challenge" {
		return out.field
	}
	return ""
}

// peek inspects current quota headroom without mutating counters, creating
// scope tables, or decaying sketches.
func (l *limiter) peek(
	r *http.Request,
	p *policy,
	ip netip.Addr,
	verb string,
	now time.Time,
	app string,
	requestPath string,
	cleared bool,
) ratePeek {
	route := p.matchLimit(requestPath)
	rules := p.matchRateRules(verb, requestPath)
	if p.PerMinute == 0 && route.limit == 0 && len(rules) == 0 {
		return ratePeek{matched: route}
	}

	quotas := make([]rateQuota, 0, 2+len(rules))
	if p.PerMinute > 0 {
		quotas = append(quotas, rateQuota{
			scope:         p.rateScope,
			key:           "ip:" + ip.String(),
			field:         "perMinute",
			action:        "block",
			rate:          float64(p.PerMinute) / 60.0,
			limit:         p.PerMinute,
			burst:         p.PerMinute,
			windowSeconds: 60,
		})
	}
	if route.limit > 0 {
		quotas = append(quotas, rateQuota{
			scope:         app + ":" + route.prefix,
			key:           "ip:" + ip.String(),
			field:         "pathLimits",
			action:        "block",
			rate:          float64(route.limit) / 60.0,
			limit:         route.limit,
			burst:         route.limit,
			windowSeconds: 60,
		})
	}
	for _, rule := range rules {
		quotas = append(quotas, rateQuota{
			scope:         app + ":rule:" + rule.id,
			key:           l.extractKey(r, ip, verb, rule, app, now),
			field:         "rateRules",
			action:        rule.action,
			rate:          rule.rate,
			limit:         rule.limit,
			burst:         rule.burst,
			windowSeconds: rule.windowSeconds,
			cleared:       rule.action == "challenge" && cleared,
		})
	}

	uniqueScopes := make([]string, 0, len(quotas))
	for _, q := range quotas {
		if !slices.Contains(uniqueScopes, q.scope) {
			uniqueScopes = append(uniqueScopes, q.scope)
		}
	}
	slices.Sort(uniqueScopes)

	// Look up only already-existing scope tables without allocating new ones.
	tables := make(map[string]*scopeTable, len(uniqueScopes))
	lockedScopes := make([]string, 0, len(uniqueScopes))
	l.mu.Lock()
	for _, sc := range uniqueScopes {
		if t := l.scopes[sc]; t != nil {
			tables[sc] = t
			lockedScopes = append(lockedScopes, sc)
		}
	}
	l.mu.Unlock()
	for _, sc := range lockedScopes {
		tables[sc].mu.Lock()
	}
	defer func() {
		for i := len(lockedScopes) - 1; i >= 0; i-- {
			tables[lockedScopes[i]].mu.Unlock()
		}
	}()

	exactCap := l.cap()
	type peekState struct {
		allowed   bool
		remaining int
		resetSec  int64
	}
	states := make([]peekState, len(quotas))
	breachIdx := -1
	breachPriority := 0
	breachAction := ""

	for i, q := range quotas {
		t := tables[q.scope]
		burstF := float64(q.burst)
		var st peekState

		if t == nil {
			st = peekState{allowed: true, remaining: q.burst, resetSec: 0}
		} else if b, exists := t.exact[q.key]; exists {
			elapsed := max(0.0, now.Sub(b.last).Seconds())
			cur := min(burstF, b.tokens+elapsed*q.rate)
			if cur >= 1.0 {
				st.allowed = true
				st.remaining = int(math.Floor(max(0, cur)))
				if cur < burstF {
					st.resetSec = max(1, int64(math.Ceil((burstF-cur)/q.rate)))
				}
			} else {
				st.allowed = false
				st.remaining = 0
				st.resetSec = max(1, int64(math.Ceil((1.0-cur)/q.rate)))
			}
		} else if len(t.exact) >= exactCap && t.cms != nil {
			hl := cmsHalfLife(q.windowSeconds)
			est := t.cms.estimate(q.key)
			limitU32 := uint32(q.burst)
			if est < limitU32 {
				st.allowed = true
				st.remaining = int(limitU32 - est)
				st.resetSec = t.cms.nextDecaySeconds(now, hl)
			} else {
				st.allowed = false
				st.remaining = 0
				st.resetSec = t.cms.nextDecaySeconds(now, hl)
			}
		} else {
			st = peekState{allowed: true, remaining: q.burst, resetSec: 0}
		}

		states[i] = st
		if !st.allowed && !q.cleared {
			prio := 0
			switch q.action {
			case "block":
				prio = 3
			case "challenge":
				prio = 2
			case "detect":
				prio = 1
			}
			if prio > breachPriority {
				breachPriority = prio
				breachIdx = i
				breachAction = q.action
			}
		}
	}

	chosenIdx := breachIdx
	if chosenIdx < 0 {
		for i := range quotas {
			if chosenIdx < 0 || states[i].remaining < states[chosenIdx].remaining {
				chosenIdx = i
			}
		}
	}
	chosen := quotas[chosenIdx]
	chosenState := states[chosenIdx]
	res := ratePeek{
		configured: true,
		action:     breachAction,
		field:      chosen.field,
		limit:      chosen.limit,
		remaining:  max(0, chosenState.remaining),
		reset:      max(0, chosenState.resetSec),
		matched:    route,
	}
	if chosen.field == "rateRules" {
		ruleOffset := 0
		if p.PerMinute > 0 {
			ruleOffset++
		}
		if route.limit > 0 {
			ruleOffset++
		}
		if idx := chosenIdx - ruleOffset; idx >= 0 && idx < len(rules) {
			res.matchedRule = rules[idx]
		}
	}
	if breachAction == "block" || breachAction == "challenge" {
		res.blocked = chosen.field
	}
	return res
}

// peekBot inspects current bot throttle quota headroom without mutating
// botCounts or botMinute.
func (l *limiter) peekBot(p *policy, ip netip.Addr, now time.Time, app string) botPeek {
	if p.BotThrottlePerMinute <= 0 {
		return botPeek{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := now.Unix() / 60
	used := 0
	exists := false
	countLen := 0
	if l.botCounts != nil && minute == l.botMinute {
		key := botBucket{"bot:" + app, ip}
		used, exists = l.botCounts[key]
		countLen = len(l.botCounts)
	}
	remaining := max(0, p.BotThrottlePerMinute-used)
	needed := 0
	if !exists {
		needed = 1
	}
	accept := remaining > 0 && countLen+needed <= 65536
	if !accept {
		remaining = 0
	}
	return botPeek{
		limit:     p.BotThrottlePerMinute,
		remaining: remaining,
		reset:     60 - now.Unix()%60,
		exceeded:  !accept,
	}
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
	if l.botCounts == nil || minute != l.botMinute {
		l.botMinute = minute
		l.botCounts = map[botBucket]int{}
	}
	key := botBucket{"bot:" + app, ip}
	used, exists := l.botCounts[key]
	remaining := p.BotThrottlePerMinute - used
	needed := 0
	if !exists {
		needed = 1
	}
	accept := remaining > 0 && len(l.botCounts)+needed <= 65536
	if accept {
		l.botCounts[key]++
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
