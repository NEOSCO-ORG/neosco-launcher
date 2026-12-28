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
type history struct {
	mu        sync.Mutex
	events    [capacity]historyEntry
	buckets   [analyticsSlots]minuteBucket
	counters  secOpsCounters
	wafBundle *atomic.Pointer[wafBundleState]
	onEvent   func(Event)
	sequence  uint64
	instance  string
	key       *[32]byte
	day       int64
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
	e.history.mu.Lock()
	e.history.onEvent = fn
	e.history.mu.Unlock()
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
	h.mu.Lock()
	if h.instance == "" {
		h.instance = rand.Text()
	}
	var key *[32]byte
	if ip.IsValid() {
		day := now.Unix() / 86400
		if h.key == nil || day != h.day || h.sequence == 0 {
			next := new([32]byte)
			rand.Read(next[:])
			h.key = next
			h.day = day
		}
		key = h.key
	}
	event.ID = h.sequence + 1
	event.At = now.UnixMilli()
	h.events[h.sequence%capacity] = historyEntry{event: event, ip: ip, key: key}
	h.sequence++
	h.recordBucket(event, now)
	h.counters.record(event, bundle)
	cb := h.onEvent
	h.mu.Unlock()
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

func (h *history) recordBucket(event Event, now time.Time) {
	minute := now.Truncate(time.Minute).Unix()
	slot := int(((minute/60)%analyticsSlots + analyticsSlots) % analyticsSlots)
	b := &h.buckets[slot]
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
