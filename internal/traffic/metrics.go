package traffic

import (
	"cmp"
	"slices"
	"time"
)

const maxCustomRuleMetricLabels = 16

type decisionKey struct {
	env    string
	app    string
	action string
	stage  string
}

type scopeKey struct {
	env string
	app string
}

type secOpsCounters struct {
	decisions   map[decisionKey]uint64
	ruleMatches map[string]uint64
	botSignals  map[string]uint64
	customRules map[string]struct{}
	rateLimits  map[scopeKey]uint64
}

type DecisionMetric struct {
	Environment string
	App         string
	Action      string
	Stage       string
	Count       uint64
}

type RuleMatchMetric struct {
	RuleID string
	Count  uint64
}

type BotSignalMetric struct {
	SignalID string
	Count    uint64
}

type RateLimitMetric struct {
	Environment string
	App         string
	Count       uint64
}

type ActiveBansMetric struct {
	Environment string
	App         string
	Count       int
}

type SecOpsMetrics struct {
	Decisions   []DecisionMetric
	RuleMatches []RuleMatchMetric
	BotSignals  []BotSignalMetric
	RateLimits  []RateLimitMetric
	ActiveBans  []ActiveBansMetric
}

func isBotSignalID(id string) bool {
	switch id {
	case "bot-missing-ua",
		"bot-headless-ua",
		"bot-automation-ua",
		"bot-short-ua",
		"bot-headless-ch-ua",
		"bot-missing-accept",
		"bot-missing-accept-language",
		"bot-missing-accept-encoding",
		"bot-missing-sec-fetch",
		"bot-missing-sec-ch-ua",
		"bot-protocol-mismatch",
		"bot-h2-connection-header",
		"bot-accept-mismatch":
		return true
	}
	return false
}

func isBuiltinRuleID(bundle *wafBundle, id string) bool {
	switch id {
	case "crs-inspection-error", "unsupported-encoding", "body-truncated", "decompressed-overflow", "missing-content-type", "malformed-content-type":
		return true
	}
	if _, ok := crsRuleID(id); ok && managedIDs()[id] {
		return true
	}
	if isCuratedRuleID(bundle, id) {
		return true
	}
	return bundle != nil && isCuratedRuleID(nil, id)
}

func normalizeStageLabel(action, stage string) string {
	if stage != "" {
		return stage
	}
	if action == "blocked" {
		return "fixed"
	}
	return "none"
}

func (c *secOpsCounters) record(event Event, bundle *wafBundle) {
	if c.decisions == nil {
		c.decisions = map[decisionKey]uint64{}
		c.ruleMatches = map[string]uint64{}
		c.botSignals = map[string]uint64{}
		c.customRules = map[string]struct{}{}
		c.rateLimits = map[scopeKey]uint64{}
	}
	dk := decisionKey{
		env:    event.Environment,
		app:    event.App,
		action: event.Action,
		stage:  normalizeStageLabel(event.Action, event.Stage),
	}
	c.decisions[dk]++
	if event.Action == "blocked" && (event.Stage == "rate" || event.Reason == "rate limit") {
		c.rateLimits[scopeKey{env: event.Environment, app: event.App}]++
	}
	for _, m := range event.Matches {
		label := m.ID
		if isBotSignalID(label) {
			c.botSignals[label]++
			continue
		}
		if !isBuiltinRuleID(bundle, label) {
			if _, ok := c.customRules[label]; !ok {
				if len(c.customRules) < maxCustomRuleMetricLabels {
					c.customRules[label] = struct{}{}
				} else {
					label = "custom-other"
				}
			}
		}
		c.ruleMatches[label]++
	}
}

func (e *Engine) SecOpsMetrics(now time.Time) SecOpsMetrics {
	var out SecOpsMetrics
	e.history.mu.Lock()
	for k, v := range e.history.counters.decisions {
		out.Decisions = append(out.Decisions, DecisionMetric{
			Environment: k.env,
			App:         k.app,
			Action:      k.action,
			Stage:       k.stage,
			Count:       v,
		})
	}
	for id, v := range e.history.counters.ruleMatches {
		out.RuleMatches = append(out.RuleMatches, RuleMatchMetric{
			RuleID: id,
			Count:  v,
		})
	}
	for id, v := range e.history.counters.botSignals {
		out.BotSignals = append(out.BotSignals, BotSignalMetric{
			SignalID: id,
			Count:    v,
		})
	}
	for k, v := range e.history.counters.rateLimits {
		out.RateLimits = append(out.RateLimits, RateLimitMetric{
			Environment: k.env,
			App:         k.app,
			Count:       v,
		})
	}
	e.history.mu.Unlock()

	banCounts := map[scopeKey]int{}
	e.bans.mu.RLock()
	nowUnix := now.Unix()
	for _, b := range e.bans.active {
		if b.Expires > nowUnix {
			banCounts[scopeKey{env: b.Environment, app: b.App}]++
		}
	}
	e.bans.mu.RUnlock()
	for k, v := range banCounts {
		out.ActiveBans = append(out.ActiveBans, ActiveBansMetric{
			Environment: k.env,
			App:         k.app,
			Count:       v,
		})
	}

	slices.SortFunc(out.Decisions, func(a, b DecisionMetric) int {
		return cmp.Or(
			cmp.Compare(a.Environment, b.Environment),
			cmp.Compare(a.App, b.App),
			cmp.Compare(a.Action, b.Action),
			cmp.Compare(a.Stage, b.Stage),
		)
	})
	slices.SortFunc(out.RuleMatches, func(a, b RuleMatchMetric) int {
		return cmp.Compare(a.RuleID, b.RuleID)
	})
	slices.SortFunc(out.BotSignals, func(a, b BotSignalMetric) int {
		return cmp.Compare(a.SignalID, b.SignalID)
	})
	slices.SortFunc(out.RateLimits, func(a, b RateLimitMetric) int {
		return cmp.Or(cmp.Compare(a.Environment, b.Environment), cmp.Compare(a.App, b.App))
	})
	slices.SortFunc(out.ActiveBans, func(a, b ActiveBansMetric) int {
		return cmp.Or(cmp.Compare(a.Environment, b.Environment), cmp.Compare(a.App, b.App))
	})
	return out
}
