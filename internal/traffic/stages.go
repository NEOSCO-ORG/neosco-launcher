package traffic

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

var stages = []string{"address", "method", "path", "country", "rate", "bot", "waf"}
var legacyStages = []string{"address", "method", "path", "country", "rate", "waf"}

func normalizeStages(order []string) []string {
	if len(order) != len(legacyStages) {
		return order
	}
	for _, stage := range legacyStages {
		if !slices.Contains(order, stage) {
			return order
		}
	}
	out := make([]string, 0, len(stages))
	for _, stage := range order {
		if stage == "waf" {
			out = append(out, "bot")
		}
		out = append(out, stage)
	}
	return out
}

func validOrder(order []string) bool {
	if len(order) != len(stages) {
		return false
	}
	for _, stage := range stages {
		if !slices.Contains(order, stage) {
			return false
		}
	}
	return true
}

// A preview supplies neither a live request nor a writer. It runs the same
// stage selection without charging a quota, inspecting a body or issuing a ban.
type evaluation struct {
	ip           netip.Addr
	method, path string
	userAgent    string
	event        *Event
	country      string
	botMatch     string
	req          *http.Request
	writer       http.ResponseWriter
}

func formatMatches(matches []Match) string {
	parts := make([]string, len(matches))
	for i, m := range matches {
		parts[i] = fmt.Sprintf("%s (+%d)", m.ID, m.Score)
	}
	return strings.Join(parts, ", ")
}

func (e *Engine) evaluate(p *policy, v *evaluation) string {
	event := v.event
	ip := v.ip
	if contains(p.exempt, ip) {
		event.Stage, event.Source, event.Reason = "exception", "*", "global address exception"
		return "allowed"
	}
	if left := e.blocked(banKey{event.Environment, event.App, ip.String()}, time.Now()); left > 0 {
		if v.writer != nil {
			v.writer.Header().Set("Retry-After", strconv.FormatInt(left, 10))
		}
		event.Stage, event.Source = "blocklist", scope(event.Environment, event.App)
		return "temporary ban"
	}
	for _, stage := range p.Stages {
		field, reason := "", ""
		switch stage {
		case "address":
			if contains(p.deny, ip) {
				field, reason = "deny", "address restriction"
			} else if len(p.allow) > 0 && !contains(p.allow, ip) {
				field, reason = "allow", "address restriction"
			}
		case "method":
			if len(p.Methods) > 0 && !slices.Contains(p.Methods, v.method) {
				field, reason = "methods", "method restriction"
			}
		case "path":
			if rejected := p.pathRestriction(v.method, v.path); rejected != "" {
				field, reason = rejected, "path restriction"
			}
		case "country":
			var code string
			code, v.country = e.lookupCountry(p, ip)
			if code != "" {
				if slices.Contains(p.DenyCountries, code) {
					field, reason = "denyCountries", "country restriction"
				} else if len(p.AllowCountries) > 0 && !slices.Contains(p.AllowCountries, code) {
					field, reason = "allowCountries", "country restriction"
				}
			}
		case "rate":
			if v.req != nil {
				blocked := e.rates.charge(v.writer, p, ip, time.Now(), scope(event.Environment, event.App), v.path)
				if blocked != "" {
					field, reason = blocked, "rate limit"
				}
			}
		case "bot":
			if p.BotMode == "off" || p.botExcluded(v.path) {
				continue
			}
			ua := v.userAgent
			ctx := context.Background()
			if v.req != nil {
				ua = v.req.Header.Get("User-Agent")
				ctx = v.req.Context()
			}
			if verified := e.matchVerifiedBot(ctx, p, ip, ua); verified != "" {
				v.botMatch = "Verified bot · " + verified
				continue
			}
			if p.BotMode == "challenge" && v.req != nil && e.hasValidClearance(v.req, event.Environment, event.App, ip, time.Now()) {
				continue
			}
			matches, score := scoreBot(v.req, v.userAgent)
			if score >= p.BotThreshold {
				event.Matches = matches
				event.Score = score
				event.Threshold = p.BotThreshold
				event.Stage, event.Source, event.Reason = stage, p.source("botMode"), "bot match"
				v.botMatch = fmt.Sprintf("Bot score %d of %d · %s", score, p.BotThreshold, formatMatches(matches))
				switch p.BotMode {
				case "throttle":
					if v.req != nil {
						if e.rates.chargeBot(v.writer, p, ip, time.Now(), scope(event.Environment, event.App)) {
							field, reason = "botThrottlePerMinute", "bot rate limit"
						}
					} else {
						field, reason = "botThrottlePerMinute", "bot throttle"
					}
				case "challenge":
					if isHTMLRequest(v.req) {
						field, reason = "botMode", "bot challenge"
					} else if v.req != nil {
						if e.rates.chargeBot(v.writer, p, ip, time.Now(), scope(event.Environment, event.App)) {
							field, reason = "botThrottlePerMinute", "bot rate limit"
						}
					}
				case "block":
					field, reason = "botMode", "bot block"
					if v.req != nil {
						if outcome := e.strikeBot(event.Environment, event.App, ip, p, time.Now()); outcome != "" {
							reason = outcome
						}
					}
				}
			}
		case "waf":
			if p.WAF == "off" || slices.Contains(p.Exclude, v.path) {
				continue
			}
			query, rawBody, decodedBody := "", "", ""
			var bodyErr error
			if v.req != nil {
				query = v.req.URL.RawQuery
				rawBody, decodedBody, bodyErr = bodyPrefix(v.req)
			}
			wafMatches, wafScore := p.inspect(v.path, query, rawBody, decodedBody)
			if bodyErr != nil {
				wafMatches = append(wafMatches, Match{ID: "unsupported-encoding", Score: p.Threshold})
				wafScore += p.Threshold
			}
			if wafScore > 0 {
				event.Matches, event.Score = wafMatches, wafScore
				event.Threshold = p.Threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), "WAF match"
				if bodyErr != nil && len(event.Matches) == 1 {
					event.Reason = "unsupported content encoding"
				}
				if event.Score >= p.Threshold && p.WAF == "block" {
					if bodyErr != nil && event.Score == p.Threshold {
						field, reason = "waf", "unsupported content encoding"
					} else {
						field, reason = "waf", "WAF block"
						if v.req != nil {
							if outcome := e.strike(event.Environment, event.App, ip, p, time.Now()); outcome != "" {
								reason = outcome
							}
						}
					}
				}
			}
		}
		if reason != "" {
			event.Stage, event.Source = stage, p.source(field)
			return reason
		}
	}
	return "allowed"
}

func (p *policy) source(field string) string {
	if source := p.origins[field]; source != "" {
		return source
	}
	return "built-in"
}
