package traffic

import (
	"net/http"
	"net/netip"
	"slices"
	"strconv"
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
			if !p.hasActiveWAF() || p.isPathExcluded(v.path) {
				continue
			}
			var (
				res     inspectResult
				bodyErr error
			)
			if v.req != nil {
				res, bodyErr = p.inspectHTTPRequest(v.method, v.path, ip, v.req)
			} else if v.sample != nil {
				res = p.inspectSample(v.method, v.path, ip, v.sample)
			} else {
				res = p.inspectParts("GET", v.path, v.query, "HTTP/1.1", ip, nil, []byte(v.body), v.body != "")
			}
			event.Matches, event.Score, event.Exceptions = res.matches, res.score, res.exceptions
			blockScore, challengeScore, interrupted := res.blockScore, res.challengeScore, res.interrupted
			if bodyErr != nil {
				event.Matches = append(event.Matches, Match{ID: "unsupported-encoding", Score: p.Threshold, Target: "encoding", Action: "deny"})
				event.Score += p.Threshold
				if p.WAF == "block" {
					blockScore += p.Threshold
					challengeScore += p.Threshold
				} else if p.WAF == "challenge" {
					challengeScore += p.Threshold
				}
			}
			if len(event.Matches) > 0 || event.Score > 0 || interrupted {
				event.Threshold = p.Threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), "WAF match"
				if bodyErr != nil && len(event.Matches) == 1 {
					event.Reason = "unsupported content encoding"
				}
				if blockScore >= p.Threshold || (interrupted && p.WAF == "block") {
					if bodyErr != nil && event.Score == p.Threshold && !interrupted {
						field, reason = "waf", "unsupported content encoding"
					} else {
						field, reason = "waf", "WAF block"
						if v.req != nil && p.WAF == "block" {
							if outcome := e.strike(event.Environment, event.App, ip, p, time.Now()); outcome != "" {
								reason = outcome
							}
						}
					}
				} else if challengeScore >= p.Threshold {
					if v.req != nil && e.hasValidClearance(v.req, event.Environment, event.App, ip, time.Now()) {
						event.Stage, event.Source, event.Reason = stage, p.source("waf"), "challenge cleared"
					} else {
						isBrowserHTML := (v.method == "GET" || v.method == "HEAD" || v.method == "") &&
							(v.req == nil || representation(v.req.Header.Get("Accept")) == "html")
						if isBrowserHTML {
							field, reason = "waf", "WAF challenge"
						} else if p.ChallengeFallback == "block" {
							field, reason = "waf", "WAF block"
						} else {
							event.Stage, event.Source, event.Reason = stage, p.source("waf"), "WAF challenge fallback"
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
