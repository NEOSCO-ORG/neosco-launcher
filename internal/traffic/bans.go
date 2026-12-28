package traffic

import (
	"container/heap"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const (
	defaultAppBanCap = 500
	globalBanCap     = 10000
)

var (
	ErrBanForbidden = errors.New("not authorized for this ban scope")
	ErrBanInput     = errors.New("check the ban scope, address, duration and reason")
)

type banKey struct{ env, app, address string }
type strikes struct {
	minute int64
	count  int
}
type escalationRecord struct {
	expires int64
	level   int
}
type banAttribution struct {
	ruleID string
	score  int
	reason string
}
type pendingBan struct {
	appScope string
	ruleID   string
}
type banHeapItem struct {
	key       banKey
	appScope  string
	expires   int64
	globalIdx int
	appIdx    int
}

type globalExpiryHeap []*banHeapItem

func (h globalExpiryHeap) Len() int           { return len(h) }
func (h globalExpiryHeap) Less(i, j int) bool { return h[i].expires < h[j].expires }
func (h globalExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].globalIdx = i
	h[j].globalIdx = j
}
func (h *globalExpiryHeap) Push(x any) {
	item := x.(*banHeapItem)
	item.globalIdx = len(*h)
	*h = append(*h, item)
}
func (h *globalExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.globalIdx = -1
	*h = old[:n-1]
	return item
}

type appExpiryHeap []*banHeapItem

func (h appExpiryHeap) Len() int           { return len(h) }
func (h appExpiryHeap) Less(i, j int) bool { return h[i].expires < h[j].expires }
func (h appExpiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].appIdx = i
	h[j].appIdx = j
}
func (h *appExpiryHeap) Push(x any) {
	item := x.(*banHeapItem)
	item.appIdx = len(*h)
	*h = append(*h, item)
}
func (h *appExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.appIdx = -1
	*h = old[:n-1]
	return item
}

type bans struct {
	mu               sync.RWMutex
	active           map[banKey]state.Ban
	history          map[banKey]escalationRecord
	appCounts        map[string]int
	tripped          map[string]bool
	attempts         map[banKey]strikes
	pending          map[banKey]pendingBan
	pendingAppCounts map[string]int
	gen              map[banKey]uint64
	epoch            uint64
	expiryItems      map[banKey]*banHeapItem
	globalExpiry     globalExpiryHeap
	appExpiry        map[string]*appExpiryHeap
	appCap           int

	// Test hooks read under mu and invoked outside mu.
	beforeDBBan  func(state.Ban)
	afterDBBan   func(state.Ban)
	afterDBUnban func(state.Ban)
}

func newBans() bans {
	return bans{
		active:           map[banKey]state.Ban{},
		history:          map[banKey]escalationRecord{},
		appCounts:        map[string]int{},
		tripped:          map[string]bool{},
		attempts:         map[banKey]strikes{},
		pending:          map[banKey]pendingBan{},
		pendingAppCounts: map[string]int{},
		gen:              map[banKey]uint64{},
		expiryItems:      map[banKey]*banHeapItem{},
		appExpiry:        map[string]*appExpiryHeap{},
	}
}

func (b *bans) ensureLocked() {
	if b.active == nil {
		b.active = map[banKey]state.Ban{}
	}
	if b.history == nil {
		b.history = map[banKey]escalationRecord{}
	}
	if b.appCounts == nil {
		b.appCounts = map[string]int{}
	}
	if b.tripped == nil {
		b.tripped = map[string]bool{}
	}
	if b.attempts == nil {
		b.attempts = map[banKey]strikes{}
	}
	if b.pending == nil {
		b.pending = map[banKey]pendingBan{}
	}
	if b.pendingAppCounts == nil {
		b.pendingAppCounts = map[string]int{}
	}
	if b.gen == nil {
		b.gen = map[banKey]uint64{}
	}
	if b.expiryItems == nil {
		b.expiryItems = map[banKey]*banHeapItem{}
	}
	if b.appExpiry == nil {
		b.appExpiry = map[string]*appExpiryHeap{}
	}
}

func (b *bans) capLimit() int {
	if b.appCap > 0 {
		return b.appCap
	}
	return defaultAppBanCap
}

// SetAppBanCap configures the per-app active ban cap. A non-positive value
// restores the default cap (500).
func (e *Engine) SetAppBanCap(limit int) {
	e.bans.mu.Lock()
	e.bans.appCap = limit
	e.bans.mu.Unlock()
}

func wafBanAttribution(matches []Match, score int, fallbackReason string) banAttribution {
	topRule := ""
	topScore := -1
	for _, m := range matches {
		if m.ID != "" && m.Score > topScore {
			topRule = m.ID
			topScore = m.Score
		}
	}
	return banAttribution{
		ruleID: topRule,
		score:  score,
		reason: fallbackReason,
	}
}

func (b *bans) decrementAppCountLocked(appScope string) {
	if b.appCounts[appScope] > 1 {
		b.appCounts[appScope]--
	} else {
		delete(b.appCounts, appScope)
	}
}

func (b *bans) upsertActiveLocked(k banKey, appScope string, entry state.Ban) {
	if _, existed := b.active[k]; !existed {
		b.appCounts[appScope]++
	}
	b.active[k] = entry
	if item, exists := b.expiryItems[k]; exists {
		item.expires = entry.Expires
		if item.globalIdx >= 0 {
			heap.Fix(&b.globalExpiry, item.globalIdx)
		}
		if appH := b.appExpiry[item.appScope]; appH != nil && item.appIdx >= 0 {
			heap.Fix(appH, item.appIdx)
		}
		return
	}
	item := &banHeapItem{
		key:       k,
		appScope:  appScope,
		expires:   entry.Expires,
		globalIdx: -1,
		appIdx:    -1,
	}
	b.expiryItems[k] = item
	heap.Push(&b.globalExpiry, item)
	appH := b.appExpiry[appScope]
	if appH == nil {
		appH = &appExpiryHeap{}
		b.appExpiry[appScope] = appH
	}
	heap.Push(appH, item)
}

func (b *bans) removeExpiryLocked(k banKey) {
	item, exists := b.expiryItems[k]
	if !exists {
		return
	}
	if item.globalIdx >= 0 {
		heap.Remove(&b.globalExpiry, item.globalIdx)
	}
	if appH := b.appExpiry[item.appScope]; appH != nil && item.appIdx >= 0 {
		heap.Remove(appH, item.appIdx)
		if len(*appH) == 0 {
			delete(b.appExpiry, item.appScope)
		}
	}
	delete(b.expiryItems, k)
}

func (b *bans) reapExpiredAppLocked(appScope string, now time.Time) {
	appH := b.appExpiry[appScope]
	if appH == nil || len(*appH) == 0 {
		return
	}
	nowUnix := now.Unix()
	if (*appH)[0].expires > nowUnix {
		return
	}
	cutoff := now.Add(-24 * time.Hour).Unix()
	for len(*appH) > 0 && (*appH)[0].expires <= nowUnix {
		item := heap.Pop(appH).(*banHeapItem)
		if item.globalIdx >= 0 {
			heap.Remove(&b.globalExpiry, item.globalIdx)
		}
		delete(b.expiryItems, item.key)
		if entry, ok := b.active[item.key]; ok {
			if entry.Expires > cutoff {
				b.history[item.key] = escalationRecord{expires: entry.Expires, level: entry.Level}
			}
			delete(b.active, item.key)
			b.decrementAppCountLocked(appScope)
		}
	}
	if len(*appH) == 0 {
		delete(b.appExpiry, appScope)
	}
}

func (b *bans) reapExpiredLocked(now time.Time) {
	nowUnix := now.Unix()
	if len(b.globalExpiry) > 0 && b.globalExpiry[0].expires <= nowUnix {
		cutoff := now.Add(-24 * time.Hour).Unix()
		for len(b.globalExpiry) > 0 && b.globalExpiry[0].expires <= nowUnix {
			item := heap.Pop(&b.globalExpiry).(*banHeapItem)
			if appH := b.appExpiry[item.appScope]; appH != nil && item.appIdx >= 0 {
				heap.Remove(appH, item.appIdx)
				if len(*appH) == 0 {
					delete(b.appExpiry, item.appScope)
				}
			}
			delete(b.expiryItems, item.key)
			if entry, ok := b.active[item.key]; ok {
				if entry.Expires > cutoff {
					b.history[item.key] = escalationRecord{expires: entry.Expires, level: entry.Level}
				}
				delete(b.active, item.key)
				b.decrementAppCountLocked(item.appScope)
			}
		}
	}
	capLimit := b.capLimit()
	for appScope := range b.tripped {
		if b.appCounts[appScope] < capLimit {
			delete(b.tripped, appScope)
		}
	}
}

func (b *bans) removeActiveLocked(k banKey) {
	if _, ok := b.active[k]; ok {
		delete(b.active, k)
		appScope := ""
		if item, exists := b.expiryItems[k]; exists {
			appScope = item.appScope
		} else {
			appScope = scope(k.env, k.app)
		}
		b.removeExpiryLocked(k)
		b.decrementAppCountLocked(appScope)
		if b.appCounts[appScope] < b.capLimit() {
			delete(b.tripped, appScope)
		}
	}
	delete(b.history, k)
	delete(b.attempts, k)
}

func (e *Engine) loadBans(now time.Time) error {
	list, err := e.db.RecentBans(now.Add(-24 * time.Hour).Unix())
	if err != nil {
		return err
	}
	nowUnix := now.Unix()
	active := make(map[banKey]state.Ban)
	history := make(map[banKey]escalationRecord, len(list))
	appCounts := map[string]int{}
	tripped := map[string]bool{}
	expiryItems := make(map[banKey]*banHeapItem)
	globalExpiry := make(globalExpiryHeap, 0, len(list))
	appExpiry := map[string]*appExpiryHeap{}

	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	e.bans.epoch++
	for k := range e.bans.pending {
		e.bans.gen[k]++
	}
	capLimit := e.bans.capLimit()
	for _, entry := range list {
		if entry.Source == "" {
			entry.Source = "auto"
		}
		k := banKey{entry.Environment, entry.App, entry.Address}
		history[k] = escalationRecord{expires: entry.Expires, level: entry.Level}
		if entry.Expires > nowUnix {
			active[k] = entry
			appScope := scope(entry.Environment, entry.App)
			appCounts[appScope]++
			if appCounts[appScope] >= capLimit {
				tripped[appScope] = true
			}
			appH := appExpiry[appScope]
			if appH == nil {
				appH = &appExpiryHeap{}
				appExpiry[appScope] = appH
			}
			item := &banHeapItem{
				key:       k,
				appScope:  appScope,
				expires:   entry.Expires,
				globalIdx: len(globalExpiry),
				appIdx:    len(*appH),
			}
			expiryItems[k] = item
			globalExpiry = append(globalExpiry, item)
			*appH = append(*appH, item)
		}
	}
	heap.Init(&globalExpiry)
	for _, appH := range appExpiry {
		heap.Init(appH)
	}
	e.bans.active = active
	e.bans.history = history
	e.bans.appCounts = appCounts
	e.bans.tripped = tripped
	e.bans.expiryItems = expiryItems
	e.bans.globalExpiry = globalExpiry
	e.bans.appExpiry = appExpiry
	e.bans.attempts = map[banKey]strikes{}
	return nil
}

func (e *Engine) checkBan(p *policy, env, app string, ip netip.Addr, now time.Time) (int64, bool) {
	if !ip.IsValid() {
		return 0, false
	}
	k := banKey{env, app, ip.String()}
	e.bans.mu.RLock()
	entry, ok := e.bans.active[k]
	e.bans.mu.RUnlock()
	if !ok {
		return 0, false
	}
	left := entry.Expires - now.Unix()
	if left <= 0 {
		return 0, false
	}
	if entry.Source == "manual" {
		return left, false
	}
	if contains(p.banExempt, ip) {
		return 0, false
	}
	if strings.HasPrefix(entry.RuleID, "bot:") {
		if p.BotMode == "block" && p.BotBanAfter > 0 {
			return left, false
		}
		return 0, false
	}
	if p.BanAfter == 0 {
		return 0, false
	}
	if strings.HasPrefix(entry.RuleID, "rate:") {
		if p.hasEnforcingRateRule() {
			return left, false
		}
		return 0, false
	}
	if p.WAF == "block" {
		return left, false
	}
	if p.WAF == "detect" {
		return 0, true
	}
	return 0, false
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
func (e *Engine) strike(env, app string, ip netip.Addr, p *policy, now time.Time, attr ...banAttribution) string {
	if p.WAF != "block" {
		return ""
	}
	a := banAttribution{reason: "WAF block"}
	if len(attr) > 0 {
		a = attr[0]
	}
	return e.recordStrike(env, app, ip, p, now, a)
}

// strikeRate records an opt-in app-scoped ban strike for abusive upstream error
// bursts on enforcing rate rules. Detect-only rules never call strikeRate.
func (e *Engine) strikeRate(env, app string, ip netip.Addr, p *policy, now time.Time, attr ...banAttribution) string {
	a := banAttribution{ruleID: "rate:limit", reason: "rate limit penalty"}
	if len(attr) > 0 {
		a = attr[0]
	}
	return e.recordStrike(env, app, ip, p, now, a)
}

func (e *Engine) recordStrike(env, app string, ip netip.Addr, p *policy, now time.Time, attr banAttribution) string {
	if p.BanAfter == 0 || !ip.IsValid() || e.db == nil || contains(p.banExempt, ip) {
		return ""
	}
	return e.strikeWithLimit(env, app, ip, p.BanAfter, p.BanMinutes, now, attr)
}

// strikeBot increments app-scoped strikes only when bot block mode is active
// and the administrator explicitly enabled botBanAfter > 0.
func (e *Engine) strikeBot(env, app string, ip netip.Addr, p *policy, now time.Time) string {
	if p.BotMode != "block" || p.BotBanAfter == 0 || !ip.IsValid() || contains(p.banExempt, ip) {
		return ""
	}
	return e.strikeWithLimit(env, app, ip, p.BotBanAfter, p.BanMinutes, now, banAttribution{ruleID: "bot:block", reason: "bot block"})
}

func (e *Engine) strikeWithLimit(env, app string, ip netip.Addr, banAfter, banMinutes int, now time.Time, attrs ...banAttribution) string {
	var attr banAttribution
	if len(attrs) > 0 {
		attr = attrs[0]
	}
	k := banKey{env, app, ip.String()}
	appScope := scope(env, app)
	b := &e.bans
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ensureLocked()

	nowUnix := now.Unix()
	if prev, exists := b.active[k]; exists {
		if prev.Expires > nowUnix {
			return ""
		}
		if prev.Expires > now.Add(-24*time.Hour).Unix() {
			b.history[k] = escalationRecord{expires: prev.Expires, level: prev.Level}
		}
		delete(b.active, k)
		b.removeExpiryLocked(k)
		b.decrementAppCountLocked(appScope)
	}
	if _, inFlight := b.pending[k]; inFlight {
		return ""
	}

	capLimit := b.capLimit()
	if b.tripped[appScope] || b.appCounts[appScope]+b.pendingAppCounts[appScope] >= capLimit {
		b.reapExpiredAppLocked(appScope, now)
		if b.appCounts[appScope]+b.pendingAppCounts[appScope] >= capLimit {
			if b.appCounts[appScope] >= capLimit {
				b.tripped[appScope] = true
			}
			return "ban circuit breaker open"
		}
		delete(b.tripped, appScope)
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

	if len(b.active)+len(b.pending) >= globalBanCap {
		b.reapExpiredLocked(now)
		if len(b.active)+len(b.pending) >= globalBanCap {
			return "ban capacity reached"
		}
	}

	level := 1
	if hist, ok := b.history[k]; ok && hist.expires > now.Add(-24*time.Hour).Unix() {
		level = min(7, hist.level+1)
	}
	duration := min(1440, banMinutes<<(level-1))
	next := state.Ban{
		ID:          rand.Text(),
		Environment: env,
		App:         app,
		Address:     k.address,
		Level:       level,
		Expires:     now.Add(time.Duration(duration) * time.Minute).Unix(),
		Source:      "auto",
		RuleID:      attr.ruleID,
		Score:       attr.score,
		Reason:      attr.reason,
	}
	startEpoch := b.epoch
	startGen := b.gen[k]
	b.pending[k] = pendingBan{appScope: appScope, ruleID: next.RuleID}
	b.pendingAppCounts[appScope]++
	beforeHook := b.beforeDBBan
	afterHook := b.afterDBBan
	b.mu.Unlock()

	if beforeHook != nil {
		beforeHook(next)
	}
	var err error
	if e.db != nil {
		err = e.db.Ban(next)
	}
	if afterHook != nil {
		afterHook(next)
	}

	b.mu.Lock()
	delete(b.pending, k)
	if b.pendingAppCounts[appScope] > 1 {
		b.pendingAppCounts[appScope]--
	} else {
		delete(b.pendingAppCounts, appScope)
	}
	if err != nil {
		if b.appCounts[appScope] < b.capLimit() {
			delete(b.tripped, appScope)
		}
		return "ban persistence failed"
	}
	if b.epoch != startEpoch || b.gen[k] != startGen {
		return ""
	}
	b.upsertActiveLocked(k, appScope, next)
	b.history[k] = escalationRecord{expires: next.Expires, level: next.Level}
	if b.appCounts[appScope] >= b.capLimit() {
		b.tripped[appScope] = true
	}
	return "temporary ban started"
}

func (e *Engine) Blocklist(user state.Identity, now time.Time) []state.Ban {
	e.bans.mu.RLock()
	defer e.bans.mu.RUnlock()
	list := []state.Ban{}
	nowUnix := now.Unix()
	for _, b := range e.bans.active {
		if user.Role(b.Environment) == "admin" && b.Expires > nowUnix {
			list = append(list, b)
		}
	}
	slices.SortFunc(list, func(a, b state.Ban) int {
		return strings.Compare(a.Environment+"/"+a.App+"/"+a.Address, b.Environment+"/"+b.App+"/"+b.Address)
	})
	return list
}

func (e *Engine) Unban(user state.Identity, id string, now time.Time) error {
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	nowUnix := now.Unix()
	for k, b := range e.bans.active {
		if b.ID == id && user.Role(b.Environment) == "admin" && b.Expires > nowUnix {
			afterHook := e.bans.afterDBUnban
			e.bans.mu.Unlock()
			err := e.db.Unban(user.Username, b)
			if afterHook != nil {
				afterHook(b)
			}
			e.bans.mu.Lock()
			if err != nil {
				return err
			}
			e.bans.gen[k]++
			if cur, ok := e.bans.active[k]; !ok || cur.ID == b.ID {
				e.bans.removeActiveLocked(k)
			}
			return nil
		}
	}
	return state.ErrMissing
}

func (e *Engine) UnbanMany(user state.Identity, ids []string, now time.Time) (int, error) {
	if len(ids) == 0 {
		return 0, ErrBanInput
	}
	wanted := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			wanted[id] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return 0, ErrBanInput
	}
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	nowUnix := now.Unix()
	var matched []state.Ban
	var keys []banKey
	for k, b := range e.bans.active {
		if _, ok := wanted[b.ID]; !ok || b.Expires <= nowUnix {
			continue
		}
		if user.Role(b.Environment) != "admin" {
			return 0, ErrBanForbidden
		}
		matched = append(matched, b)
		keys = append(keys, k)
	}
	if len(matched) == 0 {
		return 0, nil
	}
	e.bans.mu.Unlock()
	err := e.db.UnbanMany(user.Username, fmt.Sprintf("bulk:%d", len(matched)), matched)
	e.bans.mu.Lock()
	if err != nil {
		return 0, err
	}
	for i, k := range keys {
		e.bans.gen[k]++
		if cur, ok := e.bans.active[k]; !ok || cur.ID == matched[i].ID {
			e.bans.removeActiveLocked(k)
		}
	}
	return len(matched), nil
}

func (e *Engine) FlushBans(user state.Identity, env, app, ruleID string, now time.Time) (int, error) {
	env = strings.TrimSpace(env)
	app = strings.TrimSpace(app)
	ruleID = strings.TrimSpace(ruleID)
	if env == "" && app == "" && ruleID == "" {
		return 0, ErrBanInput
	}
	if app != "" && env == "" {
		return 0, ErrBanInput
	}
	if env != "" && user.Role(env) != "admin" {
		return 0, ErrBanForbidden
	}
	invalidatePending := func() {
		for k, p := range e.bans.pending {
			if user.Role(k.env) != "admin" {
				continue
			}
			if env != "" && k.env != env {
				continue
			}
			if app != "" && k.app != app {
				continue
			}
			if ruleID != "" && p.ruleID != ruleID {
				continue
			}
			e.bans.gen[k]++
		}
	}
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	nowUnix := now.Unix()
	var matched []state.Ban
	var keys []banKey
	for k, b := range e.bans.active {
		if b.Expires <= nowUnix || user.Role(b.Environment) != "admin" {
			continue
		}
		if env != "" && b.Environment != env {
			continue
		}
		if app != "" && b.App != app {
			continue
		}
		if ruleID != "" && b.RuleID != ruleID {
			continue
		}
		matched = append(matched, b)
		keys = append(keys, k)
	}
	invalidatePending()
	if len(matched) == 0 {
		return 0, nil
	}
	target := "flush"
	switch {
	case env != "" && app != "" && ruleID != "":
		target = env + "/" + app + "/rule:" + ruleID
	case env != "" && app != "":
		target = env + "/" + app
	case env != "" && ruleID != "":
		target = env + "/rule:" + ruleID
	case env != "":
		target = env
	case ruleID != "":
		target = "rule:" + ruleID
	}
	e.bans.mu.Unlock()
	err := e.db.UnbanMany(user.Username, target, matched)
	e.bans.mu.Lock()
	if err != nil {
		return 0, err
	}
	for i, k := range keys {
		e.bans.gen[k]++
		if cur, ok := e.bans.active[k]; !ok || cur.ID == matched[i].ID {
			e.bans.removeActiveLocked(k)
		}
	}
	invalidatePending()
	return len(matched), nil
}

func (e *Engine) CreateManualBan(user state.Identity, env, app, address string, minutes int, reason string, now time.Time) (state.Ban, error) {
	env = strings.TrimSpace(env)
	app = strings.TrimSpace(app)
	address = strings.TrimSpace(address)
	reason = strings.TrimSpace(reason)
	if env == "" || app == "" {
		return state.Ban{}, ErrBanInput
	}
	if user.Role(env) != "admin" {
		return state.Ban{}, ErrBanForbidden
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		return state.Ban{}, ErrBanInput
	}
	ip = ip.Unmap()
	if minutes < 1 || minutes > 1440 {
		return state.Ban{}, ErrBanInput
	}
	if reason == "" || len(reason) > 256 {
		return state.Ban{}, ErrBanInput
	}
	if e.db != nil {
		routes, err := e.db.Routes()
		if err != nil {
			return state.Ban{}, err
		}
		found := false
		for _, r := range routes {
			if r.Environment == env && r.App == app {
				found = true
				break
			}
		}
		if !found {
			return state.Ban{}, state.ErrMissing
		}
	}
	next := state.Ban{
		ID:          rand.Text(),
		Environment: env,
		App:         app,
		Address:     ip.String(),
		Level:       1,
		Expires:     now.Add(time.Duration(minutes) * time.Minute).Unix(),
		Source:      "manual",
		Reason:      reason,
		Actor:       user.Username,
	}
	k := banKey{env, app, next.Address}
	appScope := scope(env, app)
	if e.db != nil {
		if err := e.db.Ban(next); err != nil {
			return state.Ban{}, err
		}
	}
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	e.bans.gen[k]++
	e.bans.upsertActiveLocked(k, appScope, next)
	e.bans.history[k] = escalationRecord{expires: next.Expires, level: next.Level}
	return next, nil
}

func (e *Engine) BanCircuitBreakers(now time.Time) map[string]bool {
	e.bans.mu.Lock()
	defer e.bans.mu.Unlock()
	e.bans.ensureLocked()
	e.bans.reapExpiredLocked(now)
	result := make(map[string]bool, len(e.bans.tripped))
	for appScope, open := range e.bans.tripped {
		if open {
			result[appScope] = true
		}
	}
	return result
}

func (e *Engine) SecuritySignals(now time.Time) (map[string]bool, map[string]bool) {
	active := map[string]bool{}
	burst := map[string]bool{}
	cutoff := now.Add(-24 * time.Hour).Unix()
	nowUnix := now.Unix()
	e.bans.mu.Lock()
	e.bans.ensureLocked()
	e.bans.reapExpiredLocked(now)
	for _, b := range e.bans.active {
		if b.Expires > nowUnix {
			active[scope(b.Environment, b.App)] = true
		}
	}
	for k, hist := range e.bans.history {
		if hist.expires <= cutoff {
			delete(e.bans.history, k)
		}
	}
	for k, s := range e.bans.attempts {
		if s.minute < nowUnix/60 {
			delete(e.bans.attempts, k)
		}
	}
	for k := range e.bans.gen {
		if _, inFlight := e.bans.pending[k]; !inFlight {
			delete(e.bans.gen, k)
		}
	}
	e.bans.mu.Unlock()
	if e.db != nil {
		e.db.ExpireBans(cutoff)
	}
	h := &e.history
	curMinute := now.Truncate(time.Minute).Unix()
	includePrev := nowUnix-curMinute < 5
	counts := map[string]int{}
	for si := range h.shards {
		s := &h.shards[si]
		s.mu.Lock()
		for i := range s.buckets {
			b := &s.buckets[i]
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
		s.mu.Unlock()
	}
	return active, burst
}
