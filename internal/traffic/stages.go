package traffic

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

var stages = []string{"address", "method", "path", "country", "rate", "waf"}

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
// stage selection without charging a quota or issuing a ban.
type evaluation struct {
	ip           netip.Addr
	method, path string
	query, body  string
	event        *Event
	country      string
	req          *http.Request
	sample       *Sample
	writer       http.ResponseWriter
	detected     bool
	rateTargets  []chargedTarget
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
			if code != "" && code != "unmapped" {
				event.Country = code
			} else if code == "" {
				event.Country = e.countryForIP(ip)
			}
			if code != "" {
				if slices.Contains(p.DenyCountries, code) {
					field, reason = "denyCountries", "country restriction"
				} else if len(p.AllowCountries) > 0 && !slices.Contains(p.AllowCountries, code) {
					field, reason = "allowCountries", "country restriction"
				}
			}
		case "rate":
			if v.req != nil {
				now := time.Now()
				appScope := scope(event.Environment, event.App)
				cleared := false
				if p.hasChallengeRule() {
					clientHash := e.rates.clientKeyHash(appScope, ip, now)
					cleared = e.challenge.hasValidClearance(v.req, appScope, clientHash, now)
				}
				outcome := e.rates.evaluateRate(v.writer, v.req, p, ip, v.method, now, appScope, v.path, cleared)
				v.rateTargets = outcome.targets
				switch outcome.action {
				case "block":
					field, reason = outcome.field, "rate limit"
				case "challenge":
					if isBrowserChallengeEligible(v.req) && !p.preflight(v.req) {
						field, reason = outcome.field, "rate challenge"
					} else {
						field, reason = outcome.field, "rate limit"
					}
				case "detect":
					v.detected = true
					event.Stage, event.Source, event.Reason = stage, p.source(outcome.field), "rate limit detect"
				}
			}
		case "waf":
			if p.WAF == "off" || p.isPathExcluded(v.path) {
				continue
			}
			var (
				interrupted bool
				bodyInfo    bodyInspectionResult
				bodyErr     error
			)
			if v.req != nil {
				event.Matches, event.Score, interrupted, bodyInfo, bodyErr = p.inspectRequest(v.method, v.path, v.req)
			} else if v.sample != nil {
				event.Matches, event.Score, interrupted, bodyInfo = p.inspectSample(v.method, v.path, v.sample)
			} else {
				event.Matches, event.Score, interrupted = p.inspectParts("GET", v.path, v.query, "HTTP/1.1", nil, []byte(v.body), v.body != "")
			}
			if errors.Is(bodyErr, errBodyLimit) {
				field, reason = "bodyBytes", "body limit"
				break
			}
			if bodyInfo.status != "" {
				event.BodyInspection = bodyInfo.status
			}
			baseRuleTriggered := event.Score >= p.Threshold || interrupted
			if bodyErr != nil {
				event.Matches = append(event.Matches, Match{ID: "unsupported-encoding", Score: p.Threshold, Target: "encoding", Action: "deny"})
				event.Score += p.Threshold
			}
			if bodyInfo.contentTypeSignal != "" {
				event.Matches = append(event.Matches, Match{ID: bodyInfo.contentTypeSignal, Score: 0, Target: "headers", Action: "detect"})
				v.detected = true
			}
			overflowBlockReason := ""
			if bodyInfo.status == "truncated" || bodyInfo.status == "decompressed-overflow" {
				matchID := "body-truncated"
				overflowReason := "body truncated"
				if bodyInfo.status == "decompressed-overflow" {
					matchID = "decompressed-overflow"
					overflowReason = "decompressed overflow"
				}
				switch p.BodyOverflow {
				case "block":
					if p.WAF == "block" {
						event.Matches = append(event.Matches, Match{ID: matchID, Score: p.Threshold, Target: "body", Action: "deny"})
						event.Score += p.Threshold
						overflowBlockReason = overflowReason
					} else {
						event.Matches = append(event.Matches, Match{ID: matchID, Score: 0, Target: "body", Action: "detect"})
						v.detected = true
					}
				case "detect":
					event.Matches = append(event.Matches, Match{ID: matchID, Score: 0, Target: "body", Action: "detect"})
					v.detected = true
				}
			}
			if len(event.Matches) > 0 || event.Score > 0 || interrupted {
				event.Threshold = p.Threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), "WAF match"
				if bodyErr != nil && len(event.Matches) == 1 {
					event.Reason = "unsupported content encoding"
				} else if overflowBlockReason != "" && !baseRuleTriggered && bodyErr == nil {
					event.Reason = overflowBlockReason
				} else if bodyInfo.status == "truncated" && len(event.Matches) == 1 {
					event.Reason = "body truncated"
				} else if bodyInfo.status == "decompressed-overflow" && len(event.Matches) == 1 {
					event.Reason = "decompressed overflow"
				} else if bodyInfo.contentTypeSignal != "" && len(event.Matches) == 1 {
					event.Reason = strings.ReplaceAll(bodyInfo.contentTypeSignal, "-", " ")
				}
				if (event.Score >= p.Threshold || interrupted) && p.WAF == "block" {
					if baseRuleTriggered {
						field, reason = "waf", "WAF block"
						if v.req != nil {
							if outcome := e.strike(event.Environment, event.App, ip, p, time.Now()); outcome != "" {
								reason = outcome
							}
						}
					} else if bodyErr != nil {
						field, reason = "waf", "unsupported content encoding"
					} else if overflowBlockReason != "" {
						field, reason = "bodyOverflow", overflowBlockReason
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
