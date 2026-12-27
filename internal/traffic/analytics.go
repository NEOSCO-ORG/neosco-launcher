package traffic

import (
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type Counts struct {
	Allowed    int `json:"allowed"`
	Blocked    int `json:"blocked"`
	Detected   int `json:"detected"`
	Challenged int `json:"challenged,omitempty"`
}

func (c *Counts) add(action string) {
	switch action {
	case "allowed":
		c.Allowed++
	case "blocked":
		c.Blocked++
	case "detected":
		c.Detected++
	case "challenged":
		c.Challenged++
	}
}

type Analytics struct {
	Total   Counts            `json:"total"`
	Start   int64             `json:"start"`
	Minutes [15]Counts        `json:"minutes"`
	Apps    map[string]Counts `json:"apps"`
	Reasons map[string]int    `json:"reasons"`
	Matches map[string]int    `json:"matches"`
}

// Aggregate at the server so a viewer never receives individual events,
// custom rule names or client identifiers. Copy the bounded ring under lock
// and compute counts without holding up admission.
func (e *Engine) Analytics(u state.Identity, env string, now time.Time) Analytics {
	h := &e.history
	h.mu.Lock()
	entries := make([]Event, min(h.sequence, uint64(capacity)))
	copy(entries, h.events[:len(entries)])
	h.mu.Unlock()
	result := Analytics{Start: now.Truncate(time.Minute).Add(-14 * time.Minute).Unix(), Apps: map[string]Counts{}, Reasons: map[string]int{}, Matches: map[string]int{}}
	for _, v := range entries {
		role := u.Role(v.Environment)
		if role == "" || env != "" && v.Environment != env || v.At < result.Start*1000 || v.At > now.UnixMilli() {
			continue
		}
		index := (v.At/1000 - result.Start) / 60
		result.Minutes[index].add(v.Action)
		result.Total.add(v.Action)
		key := scope(v.Environment, v.App)
		counts := result.Apps[key]
		counts.add(v.Action)
		result.Apps[key] = counts
		if role == "viewer" {
			continue
		}
		if v.Action == "blocked" {
			result.Reasons[v.Reason]++
		}
		for _, m := range v.Matches {
			result.Matches[m.ID]++
		}
	}
	return result
}
