package traffic

import (
	"sort"
	"strings"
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
	Review  *ReviewQueue      `json:"review,omitempty"`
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
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.buckets {
		b := &h.buckets[i]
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
	return result
}

type ReviewQueue struct {
	Groups []ReviewGroup `json:"groups"`
	Total  int           `json:"total"`
	Events int           `json:"events"`
}

type ReviewGroup struct {
	Description string `json:"description,omitempty"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Action      string `json:"action"`
	Rule        string `json:"rule"`
	Path        string `json:"path"`
	Count       int    `json:"count"`
	Last        int64  `json:"last"`
}

// Review groups only events that can still be inspected in the live stream.
// Keep grouping off the admission path and outside the history lock.
func (e *Engine) Review(u state.Identity, env string, now time.Time) *ReviewQueue {
	start := now.Truncate(time.Minute).Add(-(analyticsSlots - 1) * time.Minute).UnixMilli()
	entries, _, _, _ := e.history.snapshot()
	type key struct {
		ackKey
		action string
	}
	indexes := make(map[key]int)
	q := &ReviewQueue{Groups: []ReviewGroup{}}
	for _, entry := range entries {
		ev := entry.event
		if ev.At < start || ev.At > now.UnixMilli() || (env != "" && ev.Environment != env) {
			continue
		}
		if ev.Action != "blocked" && ev.Action != "detected" && ev.Action != "challenged" {
			continue
		}
		role := u.Role(ev.Environment)
		if role != "operator" && role != "admin" {
			continue
		}
		ev.Path = cleanEventPath(ev.Path)
		if e.lookupEventAck(ev) != nil {
			continue
		}
		rule := eventAckRule(ev)
		k := key{ackKey{ev.Environment, ev.App, rule, ev.Path}, ev.Action}
		i, exists := indexes[k]
		if !exists {
			i = len(q.Groups)
			indexes[k] = i
			q.Groups = append(q.Groups, ReviewGroup{Environment: ev.Environment, App: ev.App, Action: ev.Action, Rule: rule, Path: ev.Path})
		}
		q.Events++
		q.Groups[i].Count++
		q.Groups[i].Last = max(q.Groups[i].Last, ev.At)
	}
	sort.SliceStable(q.Groups, func(i, j int) bool {
		a, b := q.Groups[i], q.Groups[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Last > b.Last
	})
	q.Total = len(q.Groups)
	q.Groups = q.Groups[:min(8, q.Total)]
	if len(q.Groups) > 0 {
		descriptions := make(map[string]string)
		for _, r := range managedCatalog() {
			descriptions[r.ID] = r.Description
		}
		for _, r := range curatedRuleMetadata(e.activeWAFBundle()) {
			descriptions[r.ID] = r.Description
		}
		for i, g := range q.Groups {
			id, _, _ := strings.Cut(g.Rule, ",")
			q.Groups[i].Description = descriptions[id]
		}
	}
	return q
}
