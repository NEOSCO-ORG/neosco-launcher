package traffic

import (
	"context"
	"errors"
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
// stage selection without charging a quota or issuing a ban.
type evaluation struct {
	ip           netip.Addr
	method, path string
	userAgent    string
	query, body  string
	event        *Event
	country      string
	botMatch     string
	req          *http.Request
	sample       *Sample
	writer       http.ResponseWriter
	detected     bool
	rateTargets  []chargedTarget
}

type wafOutcome struct {
	skipped     bool
	skipField   string
	skipNote    string
	matches     []Match
	score       int
	threshold   int
	interrupted bool
	reason      string
	blocked     bool
	bodyErr     error
	challenge   bool
	exceptions  []string
	bodyStatus  string
	bodyLimit   bool
	detected    bool
	field       string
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

func (e *Engine) evalCountry(p *policy, ip netip.Addr) (field, reason, code, match string) {
	code, countryMatch := e.lookupCountry(p, ip)
	if code != "" {
		if slices.Contains(p.DenyCountries, code) {
			return "denyCountries", "country restriction", code, countryMatch
		}
		if len(p.AllowCountries) > 0 && !slices.Contains(p.AllowCountries, code) {
			return "allowCountries", "country restriction", code, countryMatch
		}
	}
	return "", "", code, countryMatch
}

func (p *policy) evalWAF(verb, requestPath string, ip netip.Addr, req *http.Request, sample *Sample, query, body string) wafOutcome {
	if !p.hasActiveWAF() {
		return wafOutcome{skipped: true, skipField: "waf", skipNote: "WAF is off", threshold: p.Threshold}
	}
	if p.isPathExcluded(requestPath) {
		return wafOutcome{skipped: true, skipField: "exclude", skipNote: "path excluded from WAF", threshold: p.Threshold}
	}
	var (
		res      inspectResult
		bodyInfo bodyInspectionResult
		bodyErr  error
	)
	if req != nil {
		res, bodyInfo, bodyErr = p.inspectHTTPRequest(verb, requestPath, ip, req)
	} else if sample != nil {
		res, bodyInfo = p.inspectSample(verb, requestPath, ip, sample)
	} else {
		res = p.inspectParts("GET", requestPath, query, "HTTP/1.1", ip, nil, []byte(body), body != "")
	}
	if errors.Is(bodyErr, errBodyLimit) {
		return wafOutcome{bodyLimit: true, bodyStatus: bodyInfo.status, threshold: p.Threshold, blocked: true, field: "bodyBytes", reason: "body limit"}
	}
	matched, score := res.matches, res.score
	blockScore, challengeScore := res.blockScore, res.challengeScore
	baseRuleTriggered := blockScore >= p.Threshold || res.interrupted
	detected := false
	if bodyErr != nil {
		matched = append(matched, Match{ID: "unsupported-encoding", Score: p.Threshold, Target: "encoding", Action: "deny"})
		score += p.Threshold
		if p.WAF == "block" {
			blockScore += p.Threshold
			challengeScore += p.Threshold
		} else if p.WAF == "challenge" {
			challengeScore += p.Threshold
		}
	}
	if bodyInfo.contentTypeSignal != "" {
		matched = append(matched, Match{ID: bodyInfo.contentTypeSignal, Score: 0, Target: "headers", Action: "detect"})
		detected = true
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
				matched = append(matched, Match{ID: matchID, Score: p.Threshold, Target: "body", Action: "deny"})
				score += p.Threshold
				blockScore += p.Threshold
				overflowBlockReason = overflowReason
			} else {
				matched = append(matched, Match{ID: matchID, Score: 0, Target: "body", Action: "detect"})
				detected = true
			}
		case "detect":
			matched = append(matched, Match{ID: matchID, Score: 0, Target: "body", Action: "detect"})
			detected = true
		}
	}
	out := wafOutcome{
		matches:     matched,
		score:       score,
		threshold:   p.Threshold,
		interrupted: res.interrupted,
		bodyErr:     bodyErr,
		exceptions:  res.exceptions,
		bodyStatus:  bodyInfo.status,
		detected:    detected,
		field:       "waf",
	}
	if len(matched) > 0 || score > 0 || res.interrupted {
		out.reason = "WAF match"
		if bodyErr != nil && len(matched) == 1 {
			out.reason = "unsupported content encoding"
		} else if overflowBlockReason != "" && !baseRuleTriggered && bodyErr == nil {
			out.reason = overflowBlockReason
		} else if bodyInfo.status == "truncated" && len(matched) == 1 {
			out.reason = "body truncated"
		} else if bodyInfo.status == "decompressed-overflow" && len(matched) == 1 {
			out.reason = "decompressed overflow"
		} else if bodyInfo.contentTypeSignal != "" && len(matched) == 1 {
			out.reason = strings.ReplaceAll(bodyInfo.contentTypeSignal, "-", " ")
		}
		if blockScore >= p.Threshold || (res.interrupted && p.WAF == "block") {
			out.blocked = true
			if baseRuleTriggered {
				out.reason = "WAF block"
			} else if bodyErr != nil {
				out.reason = "unsupported content encoding"
			} else if overflowBlockReason != "" {
				out.field = "bodyOverflow"
				out.reason = overflowBlockReason
			}
		} else if challengeScore >= p.Threshold {
			out.challenge = true
		}
	}
	return out
}

// challengeDisposition decides how a request that reached the challenge
// threshold is handled: "challenge" for browser page loads, otherwise the
// configured fallback ("block" or "detect").
func (p *policy) challengeDisposition(method string, req *http.Request) string {
	isBrowserHTML := (method == "GET" || method == "HEAD" || method == "") &&
		(req == nil || representation(req.Header.Get("Accept")) == "html")
	if isBrowserHTML {
		return "challenge"
	}
	if p.ChallengeFallback == "block" {
		return "block"
	}
	return "detect"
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
	if left, detectOnly := e.checkBan(p, event.Environment, event.App, ip, time.Now()); left > 0 {
		if v.writer != nil {
			v.writer.Header().Set("Retry-After", strconv.FormatInt(left, 10))
		}
		event.Stage, event.Source = "blocklist", scope(event.Environment, event.App)
		return "temporary ban"
	} else if detectOnly {
		v.detected = true
		event.Stage, event.Source, event.Reason = "blocklist", scope(event.Environment, event.App), "temporary ban detect"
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
			var code string
			field, reason, code, v.country = e.evalCountry(p, ip)
			if code != "" && code != "unmapped" {
				event.Country = code
			} else if code == "" {
				event.Country = e.countryForIP(ip)
			}
		case "rate":
			if v.req != nil {
				now := time.Now()
				appScope := scope(event.Environment, event.App)
				cleared := false
				if p.hasChallengeRule() {
					clientHashes := e.rates.clientKeyHashes(appScope, ip, now)
					cleared = e.challenge.hasValidClearance(v.req, appScope, clientHashes, now)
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
		case "bot":
			if p.BotMode == "off" || p.botExcluded(v.path) {
				continue
			}
			var reqHeaders http.Header
			if v.req != nil {
				reqHeaders = v.req.Header
			} else if v.sample != nil && len(v.sample.Headers) > 0 {
				reqHeaders = make(http.Header, len(v.sample.Headers))
				for k, val := range v.sample.Headers {
					reqHeaders.Add(k, val)
				}
			}
			if label, ok := p.matchBotException(v.method, v.path, ip, reqHeaders); ok {
				v.botMatch = "Bot exception · " + label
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
			if p.BotMode == "challenge" && v.req != nil && e.hasValidBotClearance(v.req, event.Environment, event.App, ip, time.Now()) {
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
			res := p.evalWAF(v.method, v.path, ip, v.req, v.sample, v.query, v.body)
			if res.skipped {
				continue
			}
			if res.bodyStatus != "" {
				event.BodyInspection = res.bodyStatus
			}
			if res.bodyLimit {
				field, reason = res.field, res.reason
				break
			}
			if res.detected {
				v.detected = true
			}
			if len(res.exceptions) > 0 {
				event.Exceptions = res.exceptions
			}
			if len(res.matches) > 0 || res.score > 0 || res.interrupted {
				event.Matches, event.Score, event.Exceptions = res.matches, res.score, res.exceptions
				event.Threshold = res.threshold
				event.Stage, event.Source, event.Reason = stage, p.source("waf"), res.reason
				if res.blocked {
					field, reason = res.field, res.reason
					if res.reason == "WAF block" && v.req != nil && p.WAF == "block" {
						if outcome := e.strike(event.Environment, event.App, ip, p, time.Now(), wafBanAttribution(event.Matches, event.Score, "WAF block")); outcome != "" {
							reason = outcome
						}
					}
				} else if res.challenge {
					if v.req != nil && e.hasValidClearance(v.req, event.Environment, event.App, ip, time.Now()) {
						event.Reason = "challenge cleared"
					} else {
						switch p.challengeDisposition(v.method, v.req) {
						case "challenge":
							field, reason = "waf", "WAF challenge"
						case "block":
							field, reason = "waf", "WAF block"
						default:
							event.Reason = "WAF challenge fallback"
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
