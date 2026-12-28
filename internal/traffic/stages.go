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

// A preview or simulation runs the same stage evaluation without charging
// quotas, issuing bans, or writing response headers. When traces is non-nil,
// evaluate records a StageTrace per evaluated stage and optionally continues
// dry-run tracing after an early block when traceAll is true.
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
	now          time.Time
	dryRun       bool
	traceAll     bool
	stopped      bool
	stoppedAt    string
	traces       []StageTrace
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
	now := v.now
	if now.IsZero() {
		now = time.Now()
	}
	tracing := v.traces != nil
	stopped := v.stopped
	stoppedAt := v.stoppedAt
	primaryDecision := "allowed"

	if !stopped {
		if contains(p.exempt, ip) {
			event.Stage, event.Source, event.Reason = "exception", "*", "global address exception"
			if !tracing {
				return "allowed"
			}
			v.traces = append(v.traces, StageTrace{
				Stage:   "exception",
				Kind:    "fixed",
				Outcome: "bypassed",
				Source:  "*",
				Reason:  "global address exception",
			})
			stopped = true
			stoppedAt = "exception"
			v.traces = append(v.traces, StageTrace{
				Stage:   "blocklist",
				Kind:    "fixed",
				Outcome: "skipped",
				Detail:  "Not evaluated after exception",
			})
		} else {
			if tracing {
				v.traces = append(v.traces, StageTrace{
					Stage:   "exception",
					Kind:    "fixed",
					Outcome: "passed",
				})
			}
			if left, detectOnly := e.checkBan(p, event.Environment, event.App, ip, now); left > 0 {
				banScope := scope(event.Environment, event.App)
				if !v.dryRun && v.writer != nil {
					v.writer.Header().Set("Retry-After", strconv.FormatInt(left, 10))
				}
				event.Stage, event.Source, event.Reason = "blocklist", banScope, "temporary ban"
				if !tracing {
					return "temporary ban"
				}
				v.traces = append(v.traces, StageTrace{
					Stage:        "blocklist",
					Kind:         "fixed",
					Outcome:      "blocked",
					Source:       banScope,
					Reason:       "temporary ban",
					ResetSeconds: left,
				})
				primaryDecision = "temporary ban"
				stopped = true
				stoppedAt = "blocklist"
			} else if detectOnly {
				banScope := scope(event.Environment, event.App)
				v.detected = true
				event.Stage, event.Source, event.Reason = "blocklist", banScope, "temporary ban detect"
				if tracing {
					v.traces = append(v.traces, StageTrace{
						Stage:   "blocklist",
						Kind:    "fixed",
						Outcome: "detected",
						Source:  banScope,
						Reason:  "temporary ban detect",
					})
				}
			} else if tracing {
				v.traces = append(v.traces, StageTrace{
					Stage:   "blocklist",
					Kind:    "fixed",
					Outcome: "passed",
				})
			}
		}
	}

	for _, stage := range p.Stages {
		if stopped && !v.traceAll {
			if tracing {
				v.traces = append(v.traces, StageTrace{
					Stage:   stage,
					Kind:    "stage",
					Outcome: "skipped",
					Detail:  "Not evaluated after " + stoppedAt,
				})
			}
			continue
		}

		field, reason := "", ""
		var trace StageTrace
		if tracing {
			trace = StageTrace{Stage: stage, Kind: "stage", Outcome: "passed"}
		}

		switch stage {
		case "address":
			field, reason = p.evalAddress(ip)
			if tracing && reason != "" {
				trace.Outcome = "blocked"
				trace.Source = p.source(field)
				trace.Reason = reason
			}
		case "method":
			field, reason = p.evalMethod(v.method)
			if tracing && reason != "" {
				trace.Outcome = "blocked"
				trace.Source = p.source(field)
				trace.Reason = reason
			}
		case "path":
			field, reason = p.evalPath(v.method, v.path)
			if tracing && reason != "" {
				trace.Outcome = "blocked"
				trace.Source = p.source(field)
				trace.Reason = reason
			}
		case "country":
			var code, match string
			field, reason, code, match = e.evalCountry(p, ip)
			if !stopped {
				v.country = match
				if code != "" && code != "unmapped" {
					event.Country = code
				} else if code == "" {
					event.Country = e.countryForIP(ip)
				}
			}
			if tracing {
				if match != "" {
					trace.Detail = match
				}
				if reason != "" {
					trace.Outcome = "blocked"
					trace.Source = p.source(field)
					trace.Reason = reason
				} else if len(p.AllowCountries)+len(p.DenyCountries) == 0 {
					trace.Outcome = "skipped"
					trace.Detail = "No country rules configured"
				} else if strings.HasPrefix(match, "Country check skipped") {
					trace.Outcome = "skipped"
				}
			}
		case "rate":
			if v.req != nil {
				appScope := scope(event.Environment, event.App)
				cleared := false
				if p.hasChallengeRule() {
					clientHashes := e.rates.clientKeyHashes(appScope, ip, now)
					cleared = e.challenge.hasValidClearance(v.req, appScope, clientHashes, now)
				}
				if v.dryRun {
					peek := e.rates.peek(v.req, p, ip, v.method, now, appScope, v.path, cleared)
					if !peek.configured {
						if tracing {
							trace.Outcome = "skipped"
							trace.Detail = "No rate limit configured"
						}
					} else {
						if tracing {
							trace.Limit = peek.limit
							trace.Remaining = peek.remaining
							trace.ResetSeconds = peek.reset
							trace.Source = p.source(peek.field)
							if peek.field == "pathLimits" && peek.matched.limit > 0 {
								trace.Detail = "Path " + peek.matched.prefix
							} else if peek.field == "rateRules" && peek.matchedRule.id != "" {
								trace.Detail = "Rule " + peek.matchedRule.id + " (" + peek.matchedRule.pathPrefix + ")"
							}
						}
						switch peek.action {
						case "block":
							field, reason = peek.field, "rate limit"
							if tracing {
								trace.Outcome = "blocked"
								trace.Reason = reason
							}
						case "challenge":
							if isBrowserChallengeEligible(v.req) && !p.preflight(v.req) {
								field, reason = peek.field, "rate challenge"
							} else {
								field, reason = peek.field, "rate limit"
							}
							if tracing {
								trace.Outcome = "blocked"
								trace.Reason = reason
							}
						case "detect":
							if !stopped {
								v.detected = true
								event.Stage, event.Source, event.Reason = stage, p.source(peek.field), "rate limit detect"
							}
							if tracing {
								trace.Outcome = "detected"
								trace.Reason = "rate limit detect"
							}
						}
					}
				} else {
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
			}
		case "bot":
			if p.BotMode == "off" {
				if tracing {
					trace.Outcome = "skipped"
					trace.Source = p.source("botMode")
					trace.Detail = "Bot mitigation is off"
					trace.Threshold = p.BotThreshold
					v.traces = append(v.traces, trace)
				}
				continue
			}
			if p.botExcluded(v.path) {
				if tracing {
					trace.Outcome = "skipped"
					trace.Source = p.source("botExclude")
					trace.Detail = "path excluded from bot mitigation"
					trace.Threshold = p.BotThreshold
					v.traces = append(v.traces, trace)
				}
				continue
			}
			ua := v.userAgent
			ctx := context.Background()
			if v.req != nil {
				ua = v.req.Header.Get("User-Agent")
				ctx = v.req.Context()
			}
			if verified := e.matchVerifiedBot(ctx, p, ip, ua); verified != "" {
				if !stopped {
					v.botMatch = "Verified bot · " + verified
				}
				if tracing {
					trace.Outcome = "bypassed"
					trace.Source = p.source("verifiedBots")
					trace.Reason = "verified bot"
					trace.Detail = "Verified bot · " + verified
					v.traces = append(v.traces, trace)
				}
				continue
			}
			if p.BotMode == "challenge" && v.req != nil && e.hasValidBotClearance(v.req, event.Environment, event.App, ip, now) {
				if tracing {
					trace.Outcome = "passed"
					trace.Source = p.source("botMode")
					trace.Reason = "bot challenge cleared"
					trace.Detail = "Valid bot clearance cookie"
					trace.Threshold = p.BotThreshold
					v.traces = append(v.traces, trace)
				}
				continue
			}
			matches, score := scoreBot(v.req, v.userAgent)
			if tracing {
				trace.Score = score
				trace.Threshold = p.BotThreshold
				trace.Matches = matches
				trace.Source = p.source("botMode")
				trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", score, p.BotThreshold, p.BotMode)
			}
			if score >= p.BotThreshold {
				if !stopped {
					event.Matches = matches
					event.Score = score
					event.Threshold = p.BotThreshold
					event.Stage, event.Source, event.Reason = stage, p.source("botMode"), "bot match"
					v.botMatch = fmt.Sprintf("Bot score %d of %d · %s", score, p.BotThreshold, formatMatches(matches))
				}
				switch p.BotMode {
				case "detect":
					if !stopped {
						v.detected = true
					}
					if tracing {
						trace.Outcome = "detected"
						trace.Reason = "bot match"
					}
				case "throttle":
					if v.req != nil {
						appScope := scope(event.Environment, event.App)
						if v.dryRun {
							bp := e.rates.peekBot(p, ip, now, appScope)
							if tracing {
								trace.Limit = bp.limit
								trace.Remaining = bp.remaining
								trace.ResetSeconds = bp.reset
							}
							if bp.exceeded {
								field, reason = "botThrottlePerMinute", "bot rate limit"
								if tracing {
									trace.Outcome = "blocked"
									trace.Source = p.source(field)
									trace.Reason = reason
								}
							} else {
								if !stopped {
									v.detected = true
								}
								if tracing {
									trace.Outcome = "detected"
									trace.Reason = "bot match"
								}
							}
						} else if e.rates.chargeBot(v.writer, p, ip, now, appScope) {
							field, reason = "botThrottlePerMinute", "bot rate limit"
						} else {
							v.detected = true
						}
					} else {
						field, reason = "botThrottlePerMinute", "bot throttle"
					}
				case "challenge":
					if isHTMLRequest(v.req) {
						field, reason = "botMode", "bot challenge"
						if tracing {
							trace.Outcome = "blocked"
							trace.Source = p.source(field)
							trace.Reason = reason
						}
					} else if v.req != nil {
						appScope := scope(event.Environment, event.App)
						if v.dryRun {
							bp := e.rates.peekBot(p, ip, now, appScope)
							if tracing {
								trace.Limit = bp.limit
								trace.Remaining = bp.remaining
								trace.ResetSeconds = bp.reset
							}
							if bp.exceeded {
								field, reason = "botThrottlePerMinute", "bot rate limit"
								if tracing {
									trace.Outcome = "blocked"
									trace.Source = p.source(field)
									trace.Reason = reason
								}
							} else {
								if !stopped {
									v.detected = true
								}
								if tracing {
									trace.Outcome = "detected"
									trace.Reason = "bot match"
								}
							}
						} else if e.rates.chargeBot(v.writer, p, ip, now, appScope) {
							field, reason = "botThrottlePerMinute", "bot rate limit"
						} else {
							v.detected = true
						}
					}
				case "block":
					field, reason = "botMode", "bot block"
					if v.req != nil && !v.dryRun {
						if outcome := e.strikeBot(event.Environment, event.App, ip, p, now); outcome != "" {
							reason = outcome
						}
					}
					if tracing {
						trace.Outcome = "blocked"
						trace.Source = p.source(field)
						trace.Reason = reason
					}
				}
			}
		case "waf":
			res := p.evalWAF(v.method, v.path, ip, v.req, v.sample, v.query, v.body)
			if res.skipped {
				if tracing {
					trace.Outcome = "skipped"
					trace.Source = p.source(res.skipField)
					trace.Detail = res.skipNote
					trace.Threshold = res.threshold
					v.traces = append(v.traces, trace)
				}
				continue
			}
			if !stopped && res.bodyStatus != "" {
				event.BodyInspection = res.bodyStatus
			}
			if tracing {
				trace.Threshold = res.threshold
				trace.Score = res.score
				trace.Matches = res.matches
				trace.Exceptions = res.exceptions
				trace.BodyInspection = res.bodyStatus
				trace.Source = p.source(res.field)
			}
			if res.bodyLimit {
				field, reason = res.field, res.reason
				if tracing {
					trace.Outcome = "blocked"
					trace.Reason = reason
				}
				break
			}
			if !stopped && res.detected {
				v.detected = true
			}
			if !stopped && len(res.exceptions) > 0 {
				event.Exceptions = res.exceptions
			}
			if len(res.matches) > 0 || res.score > 0 || res.interrupted {
				if !stopped {
					event.Matches, event.Score, event.Exceptions = res.matches, res.score, res.exceptions
					event.Threshold = res.threshold
					event.Stage, event.Source, event.Reason = stage, p.source(res.field), res.reason
				}
				if res.blocked {
					field, reason = res.field, res.reason
					if res.reason == "WAF block" && v.req != nil && !v.dryRun && p.WAF == "block" {
						if outcome := e.strike(event.Environment, event.App, ip, p, now, wafBanAttribution(event.Matches, event.Score, "WAF block")); outcome != "" {
							reason = outcome
						}
					}
					if tracing {
						trace.Outcome = "blocked"
						trace.Reason = reason
						trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
					}
				} else if res.challenge {
					if v.req != nil && e.hasValidClearance(v.req, event.Environment, event.App, ip, now) {
						if !stopped {
							event.Reason = "challenge cleared"
						}
						if tracing {
							trace.Outcome = "passed"
							trace.Reason = "challenge cleared"
							trace.Detail = fmt.Sprintf("Score %d / %d (%s mode · challenge cleared)", res.score, res.threshold, p.WAF)
						}
					} else {
						switch p.challengeDisposition(v.method, v.req) {
						case "challenge":
							field, reason = "waf", "WAF challenge"
							if tracing {
								trace.Outcome = "blocked"
								trace.Reason = reason
								trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
							}
						case "block":
							field, reason = "waf", "WAF block"
							if tracing {
								trace.Outcome = "blocked"
								trace.Reason = reason
								trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
							}
						default:
							if !stopped {
								event.Reason = "WAF challenge fallback"
							}
							if tracing {
								trace.Outcome = "detected"
								trace.Reason = "WAF challenge fallback"
								trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
							}
						}
					}
				} else if tracing {
					trace.Outcome = "detected"
					trace.Reason = res.reason
					trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
				}
			} else if tracing {
				trace.Detail = fmt.Sprintf("Score 0 / %d (%s mode)", res.threshold, p.WAF)
			}
		}

		if tracing {
			v.traces = append(v.traces, trace)
		}
		if reason != "" {
			if !stopped {
				event.Stage, event.Source, event.Reason = stage, p.source(field), reason
				if !tracing {
					return reason
				}
				primaryDecision = reason
				stopped = true
				stoppedAt = stage
			}
		}
	}

	v.stopped = stopped
	v.stoppedAt = stoppedAt
	return primaryDecision
}

func (p *policy) source(field string) string {
	if source := p.origins[field]; source != "" {
		return source
	}
	return "built-in"
}
