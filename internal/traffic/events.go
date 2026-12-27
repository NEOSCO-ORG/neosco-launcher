package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const (
	capacity       = 2000
	analyticsSlots = 15
)

type Event struct {
	Stage       string  `json:"stage,omitempty"`
	Source      string  `json:"source,omitempty"`
	ID          uint64  `json:"id"`
	At          int64   `json:"at"`
	Environment string  `json:"environment"`
	App         string  `json:"app"`
	Action      string  `json:"action"`
	Reason      string  `json:"reason"`
	Method      string  `json:"method,omitempty"`
	Path        string  `json:"path,omitempty"`
	Host        string  `json:"host,omitempty"`
	Status      int     `json:"status,omitempty"`
	Country     string  `json:"country,omitempty"`
	Address     string  `json:"address,omitempty"`
	Client      string  `json:"client,omitempty"`
	Matches     []Match `json:"matches,omitempty"`
	Score       int     `json:"score,omitempty"`
	Threshold   int     `json:"threshold,omitempty"`
}
type Window struct {
	Cursor string         `json:"cursor"`
	Reset  bool           `json:"reset"`
	Events []Event        `json:"events"`
	Counts map[string]int `json:"counts"`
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
	mu       sync.Mutex
	events   [capacity]Event
	buckets  [analyticsSlots]minuteBucket
	counters secOpsCounters
	onEvent  func(Event)
	sequence uint64
	instance string
	key      [32]byte
	day      int64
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

func (h *history) record(event Event, ip netip.Addr, now time.Time) {
	h.mu.Lock()
	if h.instance == "" {
		h.instance = rand.Text()
	}
	if ip.IsValid() {
		day := now.Unix() / 86400
		if day != h.day || h.sequence == 0 {
			rand.Read(h.key[:])
			h.day = day
		}
		event.Address = ip.String()
		mac := hmac.New(sha256.New, h.key[:])
		mac.Write(ip.AsSlice())
		event.Client = hex.EncodeToString(mac.Sum(nil)[:8])
	}
	event.ID = h.sequence + 1
	event.At = now.UnixMilli()
	h.events[h.sequence%capacity] = event
	h.sequence++
	h.recordBucket(event, now)
	h.counters.record(event)
	cb := h.onEvent
	h.mu.Unlock()
	if cb != nil && (event.Action == "blocked" || event.Action == "detected") {
		redacted := event
		redacted.Address = ""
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

// Sequence numbers are scoped to the running engine. The caller receives a
// fresh bounded window after a restart or a gap outside the replay buffer.
func (e *Engine) Events(u state.Identity, cursor string) Window {
	h := &e.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.instance == "" {
		h.instance = rand.Text()
	}
	prefix := h.instance + "."
	end := h.sequence
	start := end - min(end, uint64(capacity))
	after, err := strconv.ParseUint(strings.TrimPrefix(cursor, prefix), 10, 64)
	reset := !strings.HasPrefix(cursor, prefix) || err != nil || after > end || after < start
	if reset {
		after = start
	}
	w := Window{Cursor: prefix + strconv.FormatUint(end, 10), Reset: reset, Events: []Event{}, Counts: map[string]int{}}
	for n := start; n < end; n++ {
		item := h.events[n%capacity]
		role := u.Role(item.Environment)
		if role == "" {
			continue
		}
		w.Counts[item.Action]++
		if role == "viewer" || item.ID <= after {
			continue
		}
		if role != "admin" {
			item.Address = ""
		}
		w.Events = append(w.Events, item)
	}
	return w
}
