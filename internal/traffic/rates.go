package traffic

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultExactCap       = 4096
	defaultPerIPExactCap  = 16
	clearedRateMultiplier = 4
	dailySecretGrace      = 10 * time.Minute
	scopeTableShards      = 64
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

type dailyKey struct {
	day     int64
	key     [32]byte
	prevDay int64
	prevKey [32]byte
	hasPrev bool
}

type dailySecret struct {
	current atomic.Pointer[dailyKey]
	mu      sync.Mutex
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
	day, secOfDay := utcDayAndSecond(now)
	snap := d.current.Load()
	if snap == nil || snap.day != day {
		d.mu.Lock()
		snap = d.current.Load()
		if snap == nil || snap.day != day {
			next := &dailyKey{day: day}
			if snap != nil && day == snap.day+1 {
				next.prevKey = snap.key
				next.prevDay = snap.day
				next.hasPrev = true
			}
			_, _ = rand.Read(next.key[:])
			d.current.Store(next)
			snap = next
		}
		d.mu.Unlock()
	}
	if snap.hasPrev && snap.prevDay == day-1 && secOfDay < int64(dailySecretGrace/time.Second) {
		return snap.key, snap.prevKey, true
	}
	return snap.key, [32]byte{}, false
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

type scopeShard struct {
	mu        sync.Mutex
	exact     map[string]*tokenBucket
	lastSweep time.Time
}

type scopeTable struct {
	shards     [scopeTableShards]scopeShard
	exactCount atomic.Int64
	ipMu       sync.Mutex
	ipCounts   map[string]int
	cmsMu      sync.Mutex
	cms        *countMinSketch
	cmsReady   atomic.Bool
}

func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func (t *scopeTable) shardIndex(key string) int {
	return int(fnv64a(key) & (scopeTableShards - 1))
}

func (t *scopeTable) shardFor(key string) *scopeShard {
	return &t.shards[t.shardIndex(key)]
}

func (t *scopeTable) canInsertExact(owner string, exactCap, perIPCap int) bool {
	if t.exactCount.Load() >= int64(exactCap) {
		return false
	}
	if owner != "" {
		t.ipMu.Lock()
		n := t.ipCounts[owner]
		t.ipMu.Unlock()
		if n >= perIPCap {
			return false
		}
	}
	return true
}

func (t *scopeTable) tryReserveExact(owner string, exactCap, perIPCap int) bool {
	for {
		cur := t.exactCount.Load()
		if cur >= int64(exactCap) {
			return false
		}
		if t.exactCount.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	if owner != "" {
		t.ipMu.Lock()
		if t.ipCounts[owner] >= perIPCap {
			t.ipMu.Unlock()
			t.exactCount.Add(-1)
			return false
		}
		if t.ipCounts == nil {
			t.ipCounts = map[string]int{}
		}
		t.ipCounts[owner]++
		t.ipMu.Unlock()
	}
	return true
}

func (t *scopeTable) exactLen() int {
	total := 0
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		total += len(s.exact)
		s.mu.Unlock()
	}
	return total
}

func (t *scopeTable) ownerCount(owner string) int {
	if owner == "" {
		return 0
	}
	t.ipMu.Lock()
	n := t.ipCounts[owner]
	t.ipMu.Unlock()
	return n
}

func (t *scopeTable) hasExactKey(key string) bool {
	s := t.shardFor(key)
	s.mu.Lock()
	_, ok := s.exact[key]
	s.mu.Unlock()
	return ok
}

func (t *scopeTable) exactTokens(key string) (float64, bool) {
	s := t.shardFor(key)
	s.mu.Lock()
	b, ok := s.exact[key]
	var tokens float64
	if ok {
		tokens = b.tokens
	}
	s.mu.Unlock()
	return tokens, ok
}

func (t *scopeTable) cmsActive() bool {
	return t.cmsReady.Load()
}

func (t *scopeTable) forEachExactKey(fn func(string)) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for k := range s.exact {
			fn(k)
		}
		s.mu.Unlock()
	}
}

func (t *scopeTable) cmsCheck(key string, now time.Time, hl time.Duration, limitU32 uint32) (allowed bool, remaining int, resetSec, retrySec int64) {
	t.cmsMu.Lock()
	if t.cms == nil {
		t.cms = newCountMinSketch(now)
		t.cmsReady.Store(true)
	}
	t.cms.decay(now, hl)
	est := t.cms.estimate(key)
	nextDecay := t.cms.nextDecaySeconds(now, hl)
	t.cmsMu.Unlock()
	if est < limitU32 {
		return true, int(limitU32 - est - 1), nextDecay, 0
	}
	return false, 0, nextDecay, nextDecay
}

func (t *scopeTable) cmsCharge(key string, now time.Time, hl time.Duration, limitU32 uint32) (allowed bool, remaining int, resetSec, retrySec int64) {
	t.cmsMu.Lock()
	if t.cms == nil {
		t.cms = newCountMinSketch(now)
		t.cmsReady.Store(true)
	}
	t.cms.decay(now, hl)
	est := t.cms.estimate(key)
	nextDecay := t.cms.nextDecaySeconds(now, hl)
	if est < limitU32 {
		t.cms.add(key, 1)
		t.cmsMu.Unlock()
		return true, int(limitU32 - est - 1), nextDecay, 0
	}
	t.cmsMu.Unlock()
	return false, 0, nextDecay, nextDecay
}

func (t *scopeTable) cmsCommitAdd(key string, delta uint32, now time.Time) {
	t.cmsMu.Lock()
	if t.cms == nil {
		t.cms = newCountMinSketch(now)
		t.cmsReady.Store(true)
	}
	t.cms.add(key, delta)
	t.cmsMu.Unlock()
}

func (t *scopeTable) cmsPenalize(key string, penalty uint32, now time.Time, hl time.Duration, limitU32 uint32) (used bool, exhausted bool) {
	if !t.cmsReady.Load() {
		return false, false
	}
	t.cmsMu.Lock()
	if t.cms == nil {
		t.cmsMu.Unlock()
		return false, false
	}
	t.cms.decay(now, hl)
	est := t.cms.add(key, penalty)
	t.cmsMu.Unlock()
	return true, est >= limitU32
}

func (t *scopeTable) cmsPeek(key string, now time.Time, hl time.Duration, limitU32 uint32) (used bool, allowed bool, remaining int, resetSec int64) {
	if !t.cmsReady.Load() {
		return false, false, 0, 0
	}
	t.cmsMu.Lock()
	if t.cms == nil {
		t.cmsMu.Unlock()
		return false, false, 0, 0
	}
	est := t.cms.estimate(key)
	nextDecay := t.cms.nextDecaySeconds(now, hl)
	t.cmsMu.Unlock()
	if est < limitU32 {
		return true, true, int(limitU32 - est), nextDecay
	}
	return true, false, 0, nextDecay
}

type limiter struct {
	mu       sync.RWMutex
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
	l.mu.RLock()
	t := l.scopes[scopeKey]
	l.mu.RUnlock()
	if t != nil {
		return t
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.scopes == nil {
		l.scopes = map[string]*scopeTable{}
	}
	t = l.scopes[scopeKey]
	if t == nil {
		t = &scopeTable{}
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
	configured bool
	action     string // "", "detect", "challenge", "block"
	blocked    string
	field      string
	limit      int
	remaining  int
	reset      int64
	matched    pathLimit
}

func (s *scopeShard) sweepIdle(now time.Time, rate float64, burst float64, t *scopeTable) {
	if !s.lastSweep.IsZero() && now.Sub(s.lastSweep) < 10*time.Second {
		return
	}
	s.lastSweep = now
	var removed int64
	var removedOwners map[string]int
	for k, b := range s.exact {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 && b.tokens+elapsed*rate >= burst {
			delete(s.exact, k)
			removed++
			if b.owner != "" {
				if removedOwners == nil {
					removedOwners = map[string]int{}
				}
				removedOwners[b.owner]++
			}
		}
	}
	if removed > 0 {
		t.exactCount.Add(-removed)
	}
	if len(removedOwners) > 0 {
		t.ipMu.Lock()
		for owner, n := range removedOwners {
			if rem := t.ipCounts[owner] - n; rem > 0 {
				t.ipCounts[owner] = rem
			} else {
				delete(t.ipCounts, owner)
			}
		}
		t.ipMu.Unlock()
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

	// Acquire all involved scopeShard locks in sorted (scope, shard) order to prevent deadlocks.
	type shardLock struct {
		scope string
		idx   int
		shard *scopeShard
	}
	var (
		lockBuf  [8]shardLock
		tableBuf [8]*scopeTable
		shardBuf [8]*scopeShard
		locks    = lockBuf[:0]
		qTables  = tableBuf[:0]
		qShards  = shardBuf[:0]
	)
	for _, q := range quotas {
		t := l.tableFor(q.scope)
		idx := t.shardIndex(q.key)
		sh := &t.shards[idx]
		qTables = append(qTables, t)
		qShards = append(qShards, sh)
		dup := false
		for _, lk := range locks {
			if lk.scope == q.scope && lk.idx == idx {
				dup = true
				break
			}
		}
		if !dup {
			locks = append(locks, shardLock{scope: q.scope, idx: idx, shard: sh})
		}
	}
	if len(locks) > 1 {
		slices.SortFunc(locks, func(a, b shardLock) int {
			return cmp.Or(cmp.Compare(a.scope, b.scope), cmp.Compare(a.idx, b.idx))
		})
	}
	for _, lk := range locks {
		lk.shard.mu.Lock()
	}
	defer func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].shard.mu.Unlock()
		}
	}()

	exactCap := l.cap()
	perIPCap := l.perIPCap()

	type checkState struct {
		table     *scopeTable
		shard     *scopeShard
		useCMS    bool
		tokens    float64
		allowed   bool
		remaining int
		resetSec  int64
		retrySec  int64
	}
	var stateBuf [8]checkState
	states := stateBuf[:0]
	if len(quotas) > len(stateBuf) {
		states = make([]checkState, 0, len(quotas))
	}

	var outcome rateOutcome
	breachIdx := -1
	breachPriority := 0 // 1=detect, 2=challenge, 3=block

	for i, q := range quotas {
		t := qTables[i]
		sh := qShards[i]
		burstF := float64(q.burst)
		st := checkState{table: t, shard: sh}

		b, exists := sh.exact[q.key]
		if !exists && !t.canInsertExact(q.owner, exactCap, perIPCap) {
			sh.sweepIdle(now, q.rate, burstF, t)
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
			hl := cmsHalfLife(q.windowSeconds)
			st.allowed, st.remaining, st.resetSec, st.retrySec = t.cmsCheck(q.key, now, hl, uint32(q.burst))
		}

		states = append(states, st)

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
				st.table.cmsCommitAdd(q.key, 1, now)
			} else {
				b := st.shard.exact[q.key]
				if b == nil {
					if st.table.tryReserveExact(q.owner, exactCap, perIPCap) {
						if st.shard.exact == nil {
							st.shard.exact = map[string]*tokenBucket{}
						}
						b = &tokenBucket{owner: q.owner}
						st.shard.exact[q.key] = b
					} else {
						st.table.cmsCommitAdd(q.key, 1, now)
						continue
					}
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
	sh := t.shardFor(target.key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	burstF := float64(target.burst)
	if b, ok := sh.exact[target.key]; ok {
		elapsed := max(0.0, now.Sub(b.last).Seconds())
		cur := min(burstF, b.tokens+elapsed*target.rate)
		cur = max(-burstF, cur-float64(penalty))
		b.tokens = cur
		b.last = now
		return cur < 1.0
	}
	if used, cmsExhausted := t.cmsPenalize(target.key, uint32(penalty), now, cmsHalfLife(target.windowSeconds), uint32(target.burst)); used {
		return cmsExhausted
	}
	if t.tryReserveExact(target.owner, l.cap(), l.perIPCap()) {
		cur := max(-burstF, burstF-float64(penalty))
		if sh.exact == nil {
			sh.exact = map[string]*tokenBucket{}
		}
		sh.exact[target.key] = &tokenBucket{tokens: cur, last: now, owner: target.owner}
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

	// Look up only already-existing scope tables without allocating new ones.
	type shardLock struct {
		scope string
		idx   int
		shard *scopeShard
	}
	var (
		lockBuf  [8]shardLock
		tableBuf [8]*scopeTable
		shardBuf [8]*scopeShard
		locks    = lockBuf[:0]
		qTables  = tableBuf[:0]
		qShards  = shardBuf[:0]
	)
	l.mu.RLock()
	for _, q := range quotas {
		t := l.scopes[q.scope]
		qTables = append(qTables, t)
		if t == nil {
			qShards = append(qShards, nil)
			continue
		}
		idx := t.shardIndex(q.key)
		sh := &t.shards[idx]
		qShards = append(qShards, sh)
		dup := false
		for _, lk := range locks {
			if lk.scope == q.scope && lk.idx == idx {
				dup = true
				break
			}
		}
		if !dup {
			locks = append(locks, shardLock{scope: q.scope, idx: idx, shard: sh})
		}
	}
	l.mu.RUnlock()
	if len(locks) > 1 {
		slices.SortFunc(locks, func(a, b shardLock) int {
			return cmp.Or(cmp.Compare(a.scope, b.scope), cmp.Compare(a.idx, b.idx))
		})
	}
	for _, lk := range locks {
		lk.shard.mu.Lock()
	}
	defer func() {
		for i := len(locks) - 1; i >= 0; i-- {
			locks[i].shard.mu.Unlock()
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
		t := qTables[i]
		sh := qShards[i]
		burstF := float64(q.burst)
		var st peekState

		if t == nil {
			st = peekState{allowed: true, remaining: q.burst, resetSec: 0}
		} else if b, exists := sh.exact[q.key]; exists {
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
		} else if !t.canInsertExact(q.owner, exactCap, perIPCap) && t.cmsActive() {
			hl := cmsHalfLife(q.windowSeconds)
			if used, allowed, rem, reset := t.cmsPeek(q.key, now, hl, uint32(q.burst)); used {
				st = peekState{allowed: allowed, remaining: rem, resetSec: reset}
			} else {
				st = peekState{allowed: true, remaining: q.burst, resetSec: 0}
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
	if breachAction == "block" || breachAction == "challenge" {
		res.blocked = chosen.field
	}
	return res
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
	owner := ip.String()
	key := "ip:" + owner
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	rate := float64(p.BotThrottlePerMinute) / 60.0
	burst := p.BotThrottlePerMinute
	burstF := float64(burst)
	exactCap := l.cap()
	perIPCap := l.perIPCap()

	b, exists := sh.exact[key]
	if !exists && !t.canInsertExact(owner, exactCap, perIPCap) {
		sh.sweepIdle(now, rate, burstF, t)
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
			after := cur - 1.0
			if b == nil {
				if t.tryReserveExact(owner, exactCap, perIPCap) {
					if sh.exact == nil {
						sh.exact = map[string]*tokenBucket{}
					}
					b = &tokenBucket{owner: owner}
					sh.exact[key] = b
				}
			}
			if b != nil {
				allowed = true
				b.tokens = after
				b.last = now
				remaining = int(math.Floor(max(0, after)))
				if after >= burstF {
					resetSec = 0
				} else {
					resetSec = max(1, int64(math.Ceil((burstF-after)/rate)))
				}
			} else {
				allowed, remaining, resetSec, retrySec = t.cmsCharge(key, now, cmsHalfLife(60), uint32(burst))
			}
		} else {
			allowed = false
			remaining = 0
			retrySec = max(1, int64(math.Ceil((1.0-cur)/rate)))
			resetSec = retrySec
		}
	} else {
		allowed, remaining, resetSec, retrySec = t.cmsCharge(key, now, cmsHalfLife(60), uint32(burst))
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
