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

func (c *Counts) merge(other Counts) {
	c.Allowed += other.Allowed
	c.Blocked += other.Blocked
	c.Detected += other.Detected
	c.Challenged += other.Challenged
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
// custom rule names or client identifiers. Read from the fixed 15-minute
// per-minute buckets so high-volume bursts never truncate analytics.
func (e *Engine) Analytics(u state.Identity, env string, now time.Time) Analytics {
	endMinute := now.Truncate(time.Minute).Unix()
	start := endMinute - 14*60
	result := Analytics{Start: start, Apps: map[string]Counts{}, Reasons: map[string]int{}, Matches: map[string]int{}}
	h := &e.history
	for si := range h.shards {
		s := &h.shards[si]
		s.mu.Lock()
		for i := range s.buckets {
			b := &s.buckets[i]
			if b.minute == 0 || b.minute < start || b.minute > endMinute {
				continue
			}
			index := int((b.minute - start) / 60)
			for envKey, eb := range b.envs {
				role := u.Role(envKey)
				if role == "" || env != "" && envKey != env {
					continue
				}
				result.Minutes[index].merge(eb.counts)
				result.Total.merge(eb.counts)
				for appKey, c := range eb.apps {
					key := scope(envKey, appKey)
					counts := result.Apps[key]
					counts.merge(c)
					result.Apps[key] = counts
				}
				if role == "viewer" {
					continue
				}
				for reason, n := range eb.reasons {
					result.Reasons[reason] += n
				}
				for ruleID, n := range eb.matches {
					result.Matches[ruleID] += n
				}
			}
		}
		s.mu.Unlock()
	}
	return result
}
