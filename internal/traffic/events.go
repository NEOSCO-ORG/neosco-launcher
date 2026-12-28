package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const capacity = 2000

type Event struct {
	Stage       string  `json:"stage,omitempty"`
	Source      string  `json:"source,omitempty"`
	ID          uint64  `json:"id"`
	At          int64   `json:"at"`
	Environment string  `json:"environment"`
	App         string  `json:"app"`
	Action      string  `json:"action"`
	Reason      string  `json:"reason"`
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
type historyEntry struct {
	event Event
	ip    netip.Addr
	key   *[32]byte
}
type history struct {
	mu       sync.Mutex
	events   [capacity]historyEntry
	sequence uint64
	instance string
	key      *[32]byte
	day      int64
}

func (h *history) record(event Event, ip netip.Addr, now time.Time) {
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
	h.mu.Unlock()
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
		w.Events = append(w.Events, item)
	}
	return w
}
