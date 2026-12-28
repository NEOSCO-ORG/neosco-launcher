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

const (
	defaultExactCap       = 4096
	defaultPerIPExactCap  = 16
	clearedRateMultiplier = 4
	dailySecretGrace      = 10 * time.Minute
)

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
	mu      sync.Mutex
	day     int64
	key     [32]byte
	prevDay int64
	prevKey [32]byte
	hasPrev bool
	init    bool
}

func utcDayAndSecond(now time.Time) (int64, int64) {
	sec := now.Unix()
	day := sec / 86400
	rem := sec % 86400
	if rem < 0 {
		day--
		rem += 86400
	}
	return day, rem
}

func (d *dailySecret) keysFor(now time.Time) (cur [32]byte, prev [32]byte, hasPrev bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	day, secOfDay := utcDayAndSecond(now)
	if !d.init {
		_, _ = rand.Read(d.key[:])
		d.day = day
		d.init = true
		d.hasPrev = false
	} else if day != d.day {
		if day == d.day+1 {
			d.prevKey = d.key
			d.prevDay = d.day
			d.hasPrev = true
		} else {
			d.hasPrev = false
		}
		_, _ = rand.Read(d.key[:])
		d.day = day
	}
	cur = d.key
	if d.hasPrev && d.prevDay == day-1 && secOfDay < int64(dailySecretGrace/time.Second) {
		return cur, d.prevKey, true
	}
	return cur, [32]byte{}, false
}

func hashWithKey(key [32]byte, scopeKey, kind, raw string) string {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(scopeKey))
	mac.Write([]byte{0})
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(raw))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (d *dailySecret) hash(scopeKey, kind, raw string, now time.Time) string {
	cur, _, _ := d.keysFor(now)
	return hashWithKey(cur, scopeKey, kind, raw)
}

func (d *dailySecret) hashes(scopeKey, kind, raw string, now time.Time) []string {
	cur, prev, hasPrev := d.keysFor(now)
	if hasPrev {
		return []string{
			hashWithKey(cur, scopeKey, kind, raw),
			hashWithKey(prev, scopeKey, kind, raw),
		}
	}
	return []string{hashWithKey(cur, scopeKey, kind, raw)}
}

type tokenBucket struct {
	tokens float64
	last   time.Time
	owner  string
}

type scopeTable struct {
	mu        sync.Mutex
	exact     map[string]*tokenBucket
	ipCounts  map[string]int
	cms       *countMinSketch
	lastSweep time.Time
}

type limiter struct {
	mu       sync.Mutex
	scopes   map[string]*scopeTable
	exactCap int
	secret   dailySecret
}

func (l *limiter) cap() int {
	if l.exactCap > 0 {
		return l.exactCap
	}
	return defaultExactCap
}

func (l *limiter) perIPCap() int {
	exactCap := l.cap()
	if exactCap < 4 {
		return max(1, exactCap)
	}
	return max(1, min(defaultPerIPExactCap, exactCap/4))
}

func (l *limiter) tableFor(scopeKey string) *scopeTable {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.scopes == nil {
		l.scopes = map[string]*scopeTable{}
	}
	t := l.scopes[scopeKey]
	if t == nil {
		t = &scopeTable{
			exact:    map[string]*tokenBucket{},
			ipCounts: map[string]int{},
		}
		l.scopes[scopeKey] = t
	}
	return t
}

func (l *limiter) clientKeyHash(appScope string, ip netip.Addr, now time.Time) string {
	return l.secret.hash(appScope, "client-ip", ip.String(), now)
}

func (l *limiter) clientKeyHashes(appScope string, ip netip.Addr, now time.Time) []string {
	return l.secret.hashes(appScope, "client-ip", ip.String(), now)
}

func (l *limiter) extractKey(r *http.Request, ip netip.Addr, verb string, rule compiledRateRule, appScope string, now time.Time) string {
	switch rule.keyKind {
	case "ip+method":
		return "ipm:" + ip.String() + "|" + verb
	case "header":
		if r != nil {
			if val := strings.TrimSpace(r.Header.Get(rule.keyName)); val != "" {
				ipHash := l.clientKeyHash(appScope, ip, now)
				return "hdr:" + rule.keyName + ":" + ipHash + ":" + l.secret.hash(appScope, "header:"+rule.keyName, ipHash+"\x00"+val, now)
			}
		}
		return "ip:" + ip.String()
	case "cookie":
		if r != nil {
			if c, err := r.Cookie(rule.keyName); err == nil && c.Value != "" {
				ipHash := l.clientKeyHash(appScope, ip, now)
				return "ck:" + rule.keyName + ":" + ipHash + ":" + l.secret.hash(appScope, "cookie:"+rule.keyName, ipHash+"\x00"+c.Value, now)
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
	owner         string
	field         string
	ruleID        string
	action        string
	rate          float64
	limit         int
	burst         int
	windowSeconds int
	kind          int // 1=perMinute, 2=pathLimits, 3=rateRules
	prefixLen     int
	hasMethods    bool
	rule          compiledRateRule
}

type chargedTarget struct {
	scope         string
	key           string
	owner         string
	field         string
	ruleID        string
	rate          float64
	burst         int
	windowSeconds int
	kind          int
	prefixLen     int
	hasMethods    bool
}

func selectPenaltyTarget(targets []chargedTarget) (chargedTarget, bool) {
	if len(targets) == 0 {
		return chargedTarget{}, false
	}
	best := targets[0]
	for _, cand := range targets[1:] {
		if cand.kind != best.kind {
			if cand.kind > best.kind {
				best = cand
			}
			continue
		}
		if cand.prefixLen != best.prefixLen {
			if cand.prefixLen > best.prefixLen {
				best = cand
			}
			continue
		}
		if cand.hasMethods != best.hasMethods {
			if cand.hasMethods {
				best = cand
			}
			continue
		}
		if cand.burst < best.burst {
			best = cand
		}
	}
	return best, true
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

func (t *scopeTable) canInsertExact(owner string, exactCap, perIPCap int) bool {
	if len(t.exact) >= exactCap {
		return false
	}
	if owner != "" && t.ipCounts[owner] >= perIPCap {
		return false
	}
	return true
}

func (t *scopeTable) setExact(key string, b *tokenBucket) {
	if t.exact == nil {
		t.exact = map[string]*tokenBucket{}
	}
	if _, exists := t.exact[key]; !exists && b.owner != "" {
		if t.ipCounts == nil {
			t.ipCounts = map[string]int{}
		}
		t.ipCounts[b.owner]++
	}
	t.exact[key] = b
}

func (t *scopeTable) deleteExact(key string) {
	b, exists := t.exact[key]
	if !exists {
		return
	}
	delete(t.exact, key)
	if b.owner != "" && t.ipCounts != nil {
		if n := t.ipCounts[b.owner] - 1; n > 0 {
			t.ipCounts[b.owner] = n
		} else {
			delete(t.ipCounts, b.owner)
		}
	}
}

func (t *scopeTable) sweepIdle(now time.Time, rate float64, burst float64) {
	if !t.lastSweep.IsZero() && now.Sub(t.lastSweep) < 10*time.Second {
		return
	}
	t.lastSweep = now
	for k, b := range t.exact {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 && b.tokens+elapsed*rate >= burst {
			t.deleteExact(k)
		}
	}
}

func cmsHalfLife(windowSeconds int) time.Duration {
	half := max(1, windowSeconds/2)
	return time.Duration(half) * time.Second
}

func (l *limiter) buildQuotas(
	r *http.Request,
	p *policy,
	ip netip.Addr,
	verb string,
	now time.Time,
	app string,
	requestPath string,
	cleared bool,
) ([]rateQuota, pathLimit) {
	route := p.matchLimit(requestPath)
	rules := p.matchRateRules(verb, requestPath)
	if p.PerMinute == 0 && route.limit == 0 && len(rules) == 0 {
		return nil, route
	}

	owner := ip.String()
	quotas := make([]rateQuota, 0, 2+len(rules))
	if p.PerMinute > 0 {
		quotas = append(quotas, rateQuota{
			scope:         p.rateScope,
			key:           "ip:" + owner,
			owner:         owner,
			field:         "perMinute",
			ruleID:        "rate:perMinute",
			action:        "block",
			rate:          float64(p.PerMinute) / 60.0,
			limit:         p.PerMinute,
			burst:         p.PerMinute,
			windowSeconds: 60,
			kind:          1,
		})
	}
	if route.limit > 0 {
		quotas = append(quotas, rateQuota{
			scope:         app + ":" + route.prefix,
			key:           "ip:" + owner,
			owner:         owner,
			field:         "pathLimits",
			ruleID:        "rate:pathLimits:" + route.prefix,
			action:        "block",
			rate:          float64(route.limit) / 60.0,
			limit:         route.limit,
			burst:         route.limit,
			windowSeconds: 60,
			kind:          2,
			prefixLen:     len(route.prefix),
		})
	}
	for _, rule := range rules {
		scopeName := app + ":rule:" + rule.id
		action := rule.action
		rate := rule.rate
		limit := rule.limit
		burst := rule.burst
		if rule.action == "challenge" && cleared {
			scopeName += ":cleared"
			action = "block"
			rate *= float64(clearedRateMultiplier)
			limit *= clearedRateMultiplier
			burst *= clearedRateMultiplier
		}
		quotas = append(quotas, rateQuota{
			scope:         scopeName,
			key:           l.extractKey(r, ip, verb, rule, app, now),
			owner:         owner,
			field:         "rateRules",
			ruleID:        "rate:" + rule.id,
			action:        action,
			rate:          rate,
			limit:         limit,
			burst:         burst,
			windowSeconds: rule.windowSeconds,
			kind:          3,
			prefixLen:     len(rule.pathPrefix),
			hasMethods:    len(rule.methods) > 0,
			rule:          rule,
		})
	}
	return quotas, route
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
	quotas, _ := l.buildQuotas(r, p, ip, verb, now, app, requestPath, cleared)
	if len(quotas) == 0 {
		return rateOutcome{}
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
	perIPCap := l.perIPCap()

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
		if !exists && !t.canInsertExact(q.owner, exactCap, perIPCap) {
			t.sweepIdle(now, q.rate, burstF)
		}
		if exists || t.canInsertExact(q.owner, exactCap, perIPCap) {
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
			// Exact table or per-IP slot cap reached: overflow to per-scope Count-Min Sketch (never fail closed).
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

		if !st.allowed {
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
					b = &tokenBucket{owner: q.owner}
					st.table.setExact(q.key, b)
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
				owner:         q.owner,
				field:         q.field,
				ruleID:        q.ruleID,
				rate:          q.rate,
				burst:         q.burst,
				windowSeconds: q.windowSeconds,
				kind:          q.kind,
				prefixLen:     q.prefixLen,
				hasMethods:    q.hasMethods,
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

// penalizeTarget drains extra penalty tokens from a single matched rate target
// after upstream 401/403/404 errors. Returns true if the target is now exhausted.
func (l *limiter) penalizeTarget(target chargedTarget, penalty int, now time.Time) bool {
	if penalty <= 0 || target.scope == "" {
		return false
	}
	t := l.tableFor(target.scope)
	t.mu.Lock()
	defer t.mu.Unlock()
	burstF := float64(target.burst)
	if b, ok := t.exact[target.key]; ok {
		elapsed := max(0.0, now.Sub(b.last).Seconds())
		cur := min(burstF, b.tokens+elapsed*target.rate)
		cur = max(-burstF, cur-float64(penalty))
		b.tokens = cur
		b.last = now
		return cur < 1.0
	}
	if t.cms != nil {
		hl := cmsHalfLife(target.windowSeconds)
		t.cms.decay(now, hl)
		est := t.cms.add(target.key, uint32(penalty))
		return est >= uint32(target.burst)
	}
	if t.canInsertExact(target.owner, l.cap(), l.perIPCap()) {
		cur := max(-burstF, burstF-float64(penalty))
		t.setExact(target.key, &tokenBucket{tokens: cur, last: now, owner: target.owner})
		return cur < 1.0
	}
	return false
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
	quotas, route := l.buildQuotas(r, p, ip, verb, now, app, requestPath, cleared)
	if len(quotas) == 0 {
		return ratePeek{matched: route}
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
	perIPCap := l.perIPCap()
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
		} else if !t.canInsertExact(q.owner, exactCap, perIPCap) && t.cms != nil {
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
		if !st.allowed {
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
		res.matchedRule = chosen.rule
	}
	if breachAction == "block" || breachAction == "challenge" {
		res.blocked = chosen.field
	}
	return res
}

// peekBot inspects current bot throttle quota headroom without mutating
// scope tables, token buckets, or sketches.
func (l *limiter) peekBot(p *policy, ip netip.Addr, now time.Time, app string) botPeek {
	if p.BotThrottlePerMinute <= 0 {
		return botPeek{}
	}
	burst := p.BotThrottlePerMinute
	burstF := float64(burst)
	rate := float64(burst) / 60.0

	l.mu.Lock()
	t := l.scopes["bot:"+app]
	l.mu.Unlock()
	if t == nil {
		return botPeek{
			limit:     burst,
			remaining: burst,
			reset:     0,
			exceeded:  false,
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	owner := ip.String()
	key := "ip:" + owner
	exactCap := l.cap()
	perIPCap := l.perIPCap()

	if b, exists := t.exact[key]; exists {
		elapsed := max(0.0, now.Sub(b.last).Seconds())
		cur := min(burstF, b.tokens+elapsed*rate)
		if cur >= 1.0 {
			var resetSec int64
			if cur < burstF {
				resetSec = max(1, int64(math.Ceil((burstF-cur)/rate)))
			}
			return botPeek{
				limit:     burst,
				remaining: int(math.Floor(max(0, cur))),
				reset:     resetSec,
				exceeded:  false,
			}
		}
		return botPeek{
			limit:     burst,
			remaining: 0,
			reset:     max(1, int64(math.Ceil((1.0-cur)/rate))),
			exceeded:  true,
		}
	}
	if !t.canInsertExact(owner, exactCap, perIPCap) && t.cms != nil {
		hl := cmsHalfLife(60)
		est := t.cms.estimate(key)
		limitU32 := uint32(burst)
		if est < limitU32 {
			return botPeek{
				limit:     burst,
				remaining: int(limitU32 - est),
				reset:     t.cms.nextDecaySeconds(now, hl),
				exceeded:  false,
			}
		}
		return botPeek{
			limit:     burst,
			remaining: 0,
			reset:     t.cms.nextDecaySeconds(now, hl),
			exceeded:  true,
		}
	}
	return botPeek{
		limit:     burst,
		remaining: burst,
		reset:     0,
		exceeded:  false,
	}
}

// chargeBot enforces the stricter per-IP minute quota for clients flagged by
// the bot stage in throttle mode (or non-HTML fallback from challenge mode).
// Uses per-app scopeTable token buckets with Count-Min Sketch overflow so apps
// are isolated and high-cardinality bot floods never fail closed.
func (l *limiter) chargeBot(w http.ResponseWriter, p *policy, ip netip.Addr, now time.Time, app string) bool {
	if p.BotThrottlePerMinute <= 0 {
		return false
	}
	t := l.tableFor("bot:" + app)
	t.mu.Lock()
	defer t.mu.Unlock()

	owner := ip.String()
	key := "ip:" + owner
	rate := float64(p.BotThrottlePerMinute) / 60.0
	burst := p.BotThrottlePerMinute
	burstF := float64(burst)
	exactCap := l.cap()
	perIPCap := l.perIPCap()

	b, exists := t.exact[key]
	if !exists && !t.canInsertExact(owner, exactCap, perIPCap) {
		t.sweepIdle(now, rate, burstF)
	}

	var (
		allowed   bool
		remaining int
		resetSec  int64
		retrySec  int64
	)
	if exists || t.canInsertExact(owner, exactCap, perIPCap) {
		var cur float64
		if exists {
			elapsed := max(0.0, now.Sub(b.last).Seconds())
			cur = min(burstF, b.tokens+elapsed*rate)
		} else {
			cur = burstF
		}
		if cur >= 1.0 {
			allowed = true
			after := cur - 1.0
			if b == nil {
				b = &tokenBucket{owner: owner}
				t.setExact(key, b)
			}
			b.tokens = after
			b.last = now
			remaining = int(math.Floor(max(0, after)))
			if after >= burstF {
				resetSec = 0
			} else {
				resetSec = max(1, int64(math.Ceil((burstF-after)/rate)))
			}
		} else {
			allowed = false
			remaining = 0
			retrySec = max(1, int64(math.Ceil((1.0-cur)/rate)))
			resetSec = retrySec
		}
	} else {
		if t.cms == nil {
			t.cms = newCountMinSketch(now)
		}
		hl := cmsHalfLife(60)
		t.cms.decay(now, hl)
		est := t.cms.estimate(key)
		limitU32 := uint32(burst)
		if est < limitU32 {
			allowed = true
			t.cms.add(key, 1)
			remaining = int(limitU32 - est - 1)
			resetSec = t.cms.nextDecaySeconds(now, hl)
		} else {
			allowed = false
			remaining = 0
			retrySec = t.cms.nextDecaySeconds(now, hl)
			resetSec = retrySec
		}
	}

	if w != nil {
		w.Header().Set("RateLimit-Limit", strconv.Itoa(burst))
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(max(0, remaining)))
		w.Header().Set("RateLimit-Reset", strconv.FormatInt(max(0, resetSec), 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.FormatInt(max(1, retrySec), 10))
		}
	}
	return !allowed
}
