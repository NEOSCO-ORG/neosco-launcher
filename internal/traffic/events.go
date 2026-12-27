package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const capacity = 2000

type Event struct {
	Stage        string                `json:"stage,omitempty"`
	Source       string                `json:"source,omitempty"`
	ID           uint64                `json:"id"`
	At           int64                 `json:"at"`
	Environment  string                `json:"environment"`
	App          string                `json:"app"`
	Path         string                `json:"path,omitempty"`
	Action       string                `json:"action"`
	Reason       string                `json:"reason"`
	Address      string                `json:"address,omitempty"`
	Client       string                `json:"client,omitempty"`
	Matches      []Match               `json:"matches,omitempty"`
	Score        int                   `json:"score,omitempty"`
	Threshold    int                   `json:"threshold,omitempty"`
	Acknowledged *state.Acknowledgment `json:"acknowledged,omitempty"`
}
type Window struct {
	Cursor string         `json:"cursor"`
	Reset  bool           `json:"reset"`
	Events []Event        `json:"events"`
	Counts map[string]int `json:"counts"`
}
type history struct {
	mu       sync.Mutex
	events   [capacity]Event
	sequence uint64
	instance string
	key      [32]byte
	day      int64
}

func (h *history) record(event Event, ip netip.Addr, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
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
		item.Acknowledged = e.lookupEventAck(item)
		w.Events = append(w.Events, item)
	}
	return w
}
