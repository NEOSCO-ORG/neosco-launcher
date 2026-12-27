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
	ip           netip.Addr
	method, path string
	event        *Event
	country      string
	req          *http.Request
	writer       http.ResponseWriter
}

type wafOutcome struct {
	skipped   bool
	skipField string
	skipNote  string
	matches   []Match
	score     int
	threshold int
	reason    string
	blocked   bool
	bodyErr   error
}

func (p *policy) evalAddress(ip netip.Addr) (field, reason string) {
	if contains(p.deny, ip) {
		return "deny", "address restriction"
	}
	if len(p.allow) > 0 && !contains(p.allow, ip) {
		return "allow", "address restriction"
	}
	return "", ""
}

func (p *policy) evalMethod(verb string) (field, reason string) {
	if len(p.Methods) > 0 && !slices.Contains(p.Methods, verb) {
		return "methods", "method restriction"
	}
	return "", ""
}

func (p *policy) evalPath(verb, requestPath string) (field, reason string) {
	if rejected := p.pathRestriction(verb, requestPath); rejected != "" {
		return rejected, "path restriction"
	}
	return "", ""
}

func (e *Engine) evalCountry(p *policy, ip netip.Addr) (field, reason, match string) {
	code, countryMatch := e.lookupCountry(p, ip)
	if code != "" {
		if slices.Contains(p.DenyCountries, code) {
			return "denyCountries", "country restriction", countryMatch
		}
		if len(p.AllowCountries) > 0 && !slices.Contains(p.AllowCountries, code) {
			return "allowCountries", "country restriction", countryMatch
		}
	}
	return "", "", countryMatch
}

func (p *policy) evalWAF(requestPath string, req *http.Request) wafOutcome {
	if p.WAF == "off" {
		return wafOutcome{skipped: true, skipField: "waf", skipNote: "WAF is off", threshold: p.Threshold}
	}
	if slices.Contains(p.Exclude, requestPath) {
		return wafOutcome{skipped: true, skipField: "exclude", skipNote: "path excluded from WAF", threshold: p.Threshold}
	}
	query, rawBody, decodedBody := "", "", ""
	var bodyErr error
	if req != nil {
		query = req.URL.RawQuery
		rawBody, decodedBody, bodyErr = bodyPrefix(req)
	}
	matched, score := p.inspect(requestPath, query, rawBody, decodedBody)
	if bodyErr != nil {
		matched = append(matched, Match{ID: "unsupported-encoding", Score: p.Threshold})
		score += p.Threshold
	}
	out := wafOutcome{
		matches:   matched,
		score:     score,
		threshold: p.Threshold,
		bodyErr:   bodyErr,
	}
	if score > 0 {
		out.reason = "WAF match"
		if bodyErr != nil && len(matched) == 1 {
			out.reason = "unsupported content encoding"
		}
		if score >= p.Threshold && p.WAF == "block" {
			out.blocked = true
			if bodyErr != nil && score == p.Threshold {
				out.reason = "unsupported content encoding"
			} else {
				out.reason = "WAF block"
			}
		}
	}
	return out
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
			field, reason = p.evalAddress(ip)
		case "method":
			field, reason = p.evalMethod(v.method)
		case "path":
			field, reason = p.evalPath(v.method, v.path)
		case "country":
			field, reason, v.country = e.evalCountry(p, ip)
		case "rate":
			if v.req != nil {
				blocked := e.rates.charge(v.writer, p, ip, time.Now(), scope(event.Environment, event.App), v.path)
				if blocked != "" {
					field, reason = blocked, "rate limit"
				}
			}
		case "waf":
			res := p.evalWAF(v.path, v.req)
			if res.skipped {
				continue
			}
			event.Matches, event.Score = res.matches, res.score
			if res.score > 0 {
				event.Threshold = res.threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), res.reason
				if res.blocked {
					field, reason = "waf", res.reason
					if res.reason == "WAF block" && v.req != nil {
						if outcome := e.strike(event.Environment, event.App, ip, p, time.Now()); outcome != "" {
							reason = outcome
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
