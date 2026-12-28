package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const (
	capacity       = 2000
	analyticsSlots = 15
	historyShards  = 32
)

type Event struct {
	Stage          string                `json:"stage,omitempty"`
	Source         string                `json:"source,omitempty"`
	ID             uint64                `json:"id"`
	At             int64                 `json:"at"`
	Environment    string                `json:"environment"`
	App            string                `json:"app"`
	Action         string                `json:"action"`
	Reason         string                `json:"reason"`
	Method         string                `json:"method,omitempty"`
	Path           string                `json:"path,omitempty"`
	Host           string                `json:"host,omitempty"`
	Status         int                   `json:"status,omitempty"`
	Country        string                `json:"country,omitempty"`
	Address        string                `json:"address,omitempty"`
	Client         string                `json:"client,omitempty"`
	Matches        []Match               `json:"matches,omitempty"`
	Exceptions     []string              `json:"exceptions,omitempty"`
	Score          int                   `json:"score,omitempty"`
	Threshold      int                   `json:"threshold,omitempty"`
	BodyInspection string                `json:"bodyInspection,omitempty"`
	Acknowledged   *state.Acknowledgment `json:"acknowledged,omitempty"`
}
type Window struct {
	Cursor string         `json:"cursor"`
	Reset  bool           `json:"reset"`
	Events []Event        `json:"events"`
	Counts map[string]int `json:"counts"`
}
type historyEntry struct {
	event Event
	ip    netip.Addr
	key   *[32]byte
}
type envBucket struct {
	counts   Counts
	apps     map[string]Counts
	reasons  map[string]int
	matches  map[string]int
	wafBurst map[string]int
}
type minuteBucket struct {
	minute int64
	envs   map[string]*envBucket
}
type historyKey struct {
	day int64
	key *[32]byte
}

type historyShard struct {
	mu       sync.Mutex
	buckets  [analyticsSlots]minuteBucket
	counters secOpsCounters
}

type history struct {
	mu        sync.Mutex
	events    [capacity]historyEntry
	sequence  uint64
	instance  string
	wafBundle *atomic.Pointer[wafBundleState]

	keyMu  sync.Mutex
	dayKey atomic.Pointer[historyKey]

	onEvent atomic.Pointer[func(Event)]

	shards [historyShards]historyShard
}

func (h *history) shardFor(env, app string) *historyShard {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	hash := uint64(offset64)
	for i := 0; i < len(env); i++ {
		hash ^= uint64(env[i])
		hash *= prime64
	}
	hash ^= '/'
	hash *= prime64
	for i := 0; i < len(app); i++ {
		hash ^= uint64(app[i])
		hash *= prime64
	}
	return &h.shards[hash&(historyShards-1)]
}

func (h *history) dailyKey(now time.Time) *[32]byte {
	day := now.Unix() / 86400
	cur := h.dayKey.Load()
	if cur != nil && cur.day == day {
		return cur.key
	}
	h.keyMu.Lock()
	defer h.keyMu.Unlock()
	cur = h.dayKey.Load()
	if cur != nil && cur.day == day {
		return cur.key
	}
	next := new([32]byte)
	rand.Read(next[:])
	h.dayKey.Store(&historyKey{day: day, key: next})
	return next
}

func cleanEventPath(raw string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	cleaned := path.Clean(raw)
	if len(cleaned) > 256 {
		cleaned = cleaned[:256]
	}
	return cleaned
}

func sanitizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), 255))
	for i := 0; i < len(raw) && b.Len() < 255; i++ {
		c := raw[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (e *Engine) OnSecurityEvent(fn func(Event)) {
	if fn == nil {
		e.history.onEvent.Store(nil)
		return
	}
	e.history.onEvent.Store(&fn)
}

func (e *Engine) recordEvent(event Event, ip netip.Addr, now time.Time) {
	e.history.recordWithBundle(event, ip, now, e.activeWAFBundle())
}

func (h *history) activeWAFBundle() *wafBundle {
	if h.wafBundle != nil {
		if st := h.wafBundle.Load(); st != nil && st.bundle != nil {
			return st.bundle
		}
	}
	return nil
}

func (h *history) record(event Event, ip netip.Addr, now time.Time) {
	h.recordWithBundle(event, ip, now, h.activeWAFBundle())
}

func (h *history) recordWithBundle(event Event, ip netip.Addr, now time.Time, bundle *wafBundle) {
	var key *[32]byte
	if ip.IsValid() {
		key = h.dailyKey(now)
	}
	event.At = now.UnixMilli()

	// Keep the ring-buffer critical section limited to sequence assignment and slot write.
	h.mu.Lock()
	if h.instance == "" {
		h.instance = rand.Text()
	}
	event.ID = h.sequence + 1
	h.events[h.sequence%capacity] = historyEntry{event: event, ip: ip, key: key}
	h.sequence++
	h.mu.Unlock()

	shard := h.shardFor(event.Environment, event.App)
	shard.mu.Lock()
	shard.recordBucket(event, now)
	shard.counters.record(event, bundle)
	shard.mu.Unlock()

	var cb func(Event)
	if p := h.onEvent.Load(); p != nil {
		cb = *p
	}
	if cb != nil && (event.Action == "blocked" || event.Action == "detected" || event.Action == "challenged") {
		redacted := event
		redacted.Address = ""
		if ip.IsValid() && key != nil {
			var (
				sum   [sha256.Size]byte
				token [16]byte
				ipBuf [16]byte
			)
			mac := hmac.New(sha256.New, key[:])
			if ip.Is4() {
				a4 := ip.As4()
				copy(ipBuf[:4], a4[:])
				mac.Write(ipBuf[:4])
			} else {
				ipBuf = ip.As16()
				mac.Write(ipBuf[:])
			}
			digest := mac.Sum(sum[:0])
			hex.Encode(token[:], digest[:8])
			redacted.Client = string(token[:])
		}
		cb(redacted)
	}
}

func (s *historyShard) recordBucket(event Event, now time.Time) {
	minute := now.Truncate(time.Minute).Unix()
	slot := int(((minute/60)%analyticsSlots + analyticsSlots) % analyticsSlots)
	b := &s.buckets[slot]
	if b.minute > minute {
		return
	}
	if b.minute < minute || b.envs == nil {
		*b = minuteBucket{
			minute: minute,
			envs:   map[string]*envBucket{},
		}
	}
	eb := b.envs[event.Environment]
	if eb == nil {
		eb = &envBucket{
			apps:     map[string]Counts{},
			reasons:  map[string]int{},
			matches:  map[string]int{},
			wafBurst: map[string]int{},
		}
		b.envs[event.Environment] = eb
	}
	eb.counts.add(event.Action)
	appCounts := eb.apps[event.App]
	appCounts.add(event.Action)
	eb.apps[event.App] = appCounts
	if event.Action == "blocked" {
		eb.reasons[event.Reason]++
	}
	for _, m := range event.Matches {
		eb.matches[m.ID]++
	}
	if event.Threshold > 0 && event.Score >= event.Threshold {
		eb.wafBurst[event.App]++
	}
}

func (h *history) snapshot() ([]historyEntry, string, uint64, uint64) {
	h.mu.Lock()
	if h.instance == "" {
		h.instance = rand.Text()
	}
	instance := h.instance
	end := h.sequence
	count := min(end, uint64(capacity))
	start := end - count
	var entries []historyEntry
	if count > 0 {
		entries = make([]historyEntry, count)
		if end <= capacity {
			copy(entries, h.events[:count])
		} else {
			head := int(end % capacity)
			n := copy(entries, h.events[head:])
			copy(entries[n:], h.events[:head])
		}
	}
	h.mu.Unlock()
	return entries, instance, start, end
}

// Sequence numbers are scoped to the running engine. The caller receives a
// fresh bounded window after a restart or a gap outside the replay buffer.
func (e *Engine) Events(u state.Identity, cursor string) Window {
	entries, instance, start, end := e.history.snapshot()
	prefix := instance + "."
	after, err := strconv.ParseUint(strings.TrimPrefix(cursor, prefix), 10, 64)
	reset := !strings.HasPrefix(cursor, prefix) || err != nil || after > end || after < start
	if reset {
		after = start
	}
	w := Window{
		Cursor: prefix + strconv.FormatUint(end, 10),
		Reset:  reset,
		Events: make([]Event, 0, int(end-after)),
		Counts: map[string]int{},
	}
	var (
		macKey *[32]byte
		mac    hash.Hash
		sum    [sha256.Size]byte
		token  [16]byte
		ipBuf  [16]byte
	)
	for _, entry := range entries {
		item := entry.event
		role := u.Role(item.Environment)
		if role == "" {
			continue
		}
		w.Counts[item.Action]++
		if role == "viewer" || item.ID <= after {
			continue
		}
		item.Address = ""
		item.Client = ""
		if entry.ip.IsValid() {
			if role == "admin" {
				item.Address = entry.ip.String()
			}
			if entry.key != nil {
				if entry.key != macKey {
					macKey = entry.key
					mac = hmac.New(sha256.New, macKey[:])
				} else {
					mac.Reset()
				}
				if entry.ip.Is4() {
					a4 := entry.ip.As4()
					copy(ipBuf[:4], a4[:])
					mac.Write(ipBuf[:4])
				} else {
					ipBuf = entry.ip.As16()
					mac.Write(ipBuf[:])
				}
				digest := mac.Sum(sum[:0])
				hex.Encode(token[:], digest[:8])
				item.Client = string(token[:])
			}
		}
		item.Acknowledged = e.lookupEventAck(item)
		w.Events = append(w.Events, item)
	}
	return w
}
