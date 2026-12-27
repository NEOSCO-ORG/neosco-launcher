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
// stage selection without charging a quota, inspecting a body or issuing a ban.
type evaluation struct {
	ip                  netip.Addr
	method, path, query string
	event               *Event
	country             string
	req                 *http.Request
	writer              http.ResponseWriter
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
		case "waf":
			if !p.hasActiveWAF() || slices.Contains(p.Exclude, v.path) {
				continue
			}
			query, body, contentType := v.query, "", ""
			var headers http.Header
			var bodyErr error
			if v.req != nil {
				query = v.req.URL.RawQuery
				headers = v.req.Header
				contentType = v.req.Header.Get("Content-Type")
				body, bodyErr = bodyPrefix(v.req)
			}
			res := p.inspectRequest(inspectRequest{
				method:      v.method,
				ip:          ip,
				path:        v.path,
				query:       query,
				headers:     headers,
				body:        body,
				contentType: contentType,
			})
			event.Matches, event.Score, event.Exceptions = res.matches, res.score, res.exceptions
			blockScore, challengeScore := res.blockScore, res.challengeScore
			if bodyErr != nil {
				event.Matches = append(event.Matches, Match{ID: "unsupported-encoding", Score: p.Threshold})
				event.Score += p.Threshold
				if p.WAF == "block" {
					blockScore += p.Threshold
					challengeScore += p.Threshold
				} else if p.WAF == "challenge" {
					challengeScore += p.Threshold
				}
			}
			if event.Score > 0 {
				event.Threshold = p.Threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), "WAF match"
				if bodyErr != nil && len(event.Matches) == 1 {
					event.Reason = "unsupported content encoding"
				}
				if blockScore >= p.Threshold {
					if bodyErr != nil && event.Score == p.Threshold {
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
