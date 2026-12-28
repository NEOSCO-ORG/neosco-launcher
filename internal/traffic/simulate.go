package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// ErrSample indicates a malformed or oversized simulation request fixture.
var ErrSample = errors.New("check the sample request method, path, headers, cookies, and body size")

// SampleCookies accepts either a JSON object of cookie name/value pairs or a
// semicolon-separated Cookie header string.
type SampleCookies map[string]string

func (c *SampleCookies) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*c = nil
		return nil
	}
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		if strings.TrimSpace(raw) == "" {
			*c = nil
			return nil
		}
		out := map[string]string{}
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, val, ok := strings.Cut(part, "=")
			if !ok {
				return ErrSample
			}
			name = strings.TrimSpace(name)
			if name == "" {
				return ErrSample
			}
			out[name] = strings.TrimSpace(val)
		}
		*c = out
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return err
	}
	*c = m
	return nil
}

const (
	maxSampleHeaders = 64
	maxSampleCookies = 64
)

func buildSampleRequest(sample *Sample) (*http.Request, string, error) {
	if sample == nil {
		return nil, "", ErrSample
	}
	verb := strings.TrimSpace(sample.Method)
	if !method.MatchString(verb) {
		return nil, "", ErrSample
	}
	rawPath := sample.Path
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") || strings.ContainsAny(rawPath, "\r\n") {
		return nil, "", ErrSample
	}
	rawQuery := strings.TrimPrefix(sample.Query, "?")
	if strings.ContainsAny(rawQuery, "\r\n") {
		return nil, "", ErrSample
	}
	pathPart := rawPath
	if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
		pathPart = rawPath[:idx]
		if rawQuery == "" {
			rawQuery = rawPath[idx+1:]
		}
	}
	if len(sample.Headers) > maxSampleHeaders || len(sample.Cookies) > maxSampleCookies {
		return nil, "", ErrSample
	}
	if len(sample.Body) > inspectionLimit {
		return nil, "", ErrSample
	}
	if strings.ContainsAny(sample.ContentType, "\r\n") || strings.ContainsAny(sample.Forwarded, "\r\n") {
		return nil, "", ErrSample
	}
	var body io.ReadCloser = http.NoBody
	var contentLength int64
	if len(sample.Body) > 0 {
		body = io.NopCloser(bytes.NewReader([]byte(sample.Body)))
		contentLength = int64(len(sample.Body))
	}
	req := &http.Request{
		Method:        verb,
		URL:           &url.URL{Path: pathPart, RawQuery: rawQuery},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Host:          "simulation.local",
		Body:          body,
		ContentLength: contentLength,
	}
	headerKeys := make([]string, 0, len(sample.Headers))
	for k := range sample.Headers {
		headerKeys = append(headerKeys, k)
	}
	slices.Sort(headerKeys)
	for _, k := range headerKeys {
		v := sample.Headers[k]
		name := strings.TrimSpace(k)
		if name == "" || strings.ContainsAny(name, ":\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, "", ErrSample
		}
		if strings.EqualFold(name, "Host") {
			req.Host = v
			continue
		}
		req.Header.Add(name, v)
	}
	if sample.ContentType != "" {
		req.Header.Set("Content-Type", sample.ContentType)
	}
	if sample.UserAgent != "" && req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", sample.UserAgent)
	}
	if sample.Forwarded != "" {
		req.Header.Add("X-Forwarded-For", sample.Forwarded)
	}
	cookieKeys := make([]string, 0, len(sample.Cookies))
	for k := range sample.Cookies {
		cookieKeys = append(cookieKeys, k)
	}
	slices.Sort(cookieKeys)
	for _, k := range cookieKeys {
		v := sample.Cookies[k]
		name := strings.TrimSpace(k)
		if name == "" || strings.ContainsAny(name, "=;\r\n ") || strings.ContainsAny(v, ";\r\n") {
			return nil, "", ErrSample
		}
		req.AddCookie(&http.Cookie{Name: name, Value: v})
	}
	return req, pathPart, nil
}

func fixedDecisionSource(p *policy, decision string) string {
	switch decision {
	case "untrusted proxy":
		if p.RequireProxy {
			return p.source("requireProxy")
		}
		return p.source("trusted")
	case "URL limit":
		return p.source("urlBytes")
	case "body limit", "length required":
		return p.source("bodyBytes")
	case "header limit":
		return p.source("headerBytes")
	default:
		return "built-in"
	}
}

func (e *Engine) scopeExists(env, app string) error {
	if e.db == nil || (env == "" && app == "") {
		return nil
	}
	routes, err := e.db.Routes()
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Environment == env && r.App == app {
			return nil
		}
	}
	return state.ErrMissing
}

func (e *Engine) resolveSimulationPolicy(env, app string, draft Patch) (*policy, error) {
	key := scope(env, app)
	e.mu.RLock()
	layers := map[string]string{"*": e.layers["*"]}
	if env != "" {
		if raw, ok := e.layers[env]; ok {
			layers[env] = raw
		}
	}
	if app != "" {
		if raw, ok := e.layers[key]; ok {
			layers[key] = raw
		}
	}
	e.mu.RUnlock()

	bundle := e.activeWAFBundle()
	p, v := resolveWithBundle(layers, env, app, bundle)
	if draft == nil {
		return p, nil
	}
	raw, err := json.Marshal(draft)
	if err != nil {
		return nil, ErrPolicy
	}
	if _, _, err = mergeWithBundle(v.Inherited, key, string(raw), bundle); err != nil {
		return nil, err
	}
	if len(draft) == 0 {
		delete(layers, key)
	} else {
		layers[key] = string(raw)
	}
	p, _ = resolveWithBundle(layers, env, app, bundle)
	return p, nil
}

// Simulate evaluates a synthetic L7 request against the saved or draft policy
// for the given scope without acquiring e.edit.Lock() or mutating rate limits,
// bans, concurrency, history, or stored policy layers.
func (e *Engine) Simulate(input SimulationInput) (SimulationReport, error) {
	req, pathPart, err := buildSampleRequest(input.Sample)
	if err != nil {
		return SimulationReport{}, err
	}
	if err := e.scopeExists(input.Environment, input.App); err != nil {
		return SimulationReport{}, err
	}
	p, err := e.resolveSimulationPolicy(input.Environment, input.App, input.Settings)
	if err != nil {
		return SimulationReport{}, err
	}
	return e.simulatePolicy(p, input, req, pathPart, time.Now()), nil
}

func (e *Engine) simulatePolicy(p *policy, input SimulationInput, req *http.Request, pathPart string, now time.Time) SimulationReport {
	sample := input.Sample
	verb := req.Method
	if p.preflight(req) {
		verb = req.Header.Get("Access-Control-Request-Method")
	}

	report := SimulationReport{
		Result: SampleResult{Decision: "allowed"},
		Stages: make([]StageTrace, 0, len(p.Stages)+4),
	}
	if rule := p.matchLimit(pathPart); rule.limit > 0 {
		report.Result.MatchedLimit = fmt.Sprintf("%s · %d requests per minute per address on each application", rule.prefix, rule.limit)
	}

	forwarded := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
	ip, fixedDecision := p.fixed(strings.TrimSpace(sample.Address), forwarded, len(req.URL.RequestURI()), req.ContentLength)
	if fixedDecision == "allowed" && headerSize(req) > p.HeaderBytes {
		fixedDecision = "header limit"
	}

	stopped := false
	stoppedAt := ""
	if fixedDecision != "allowed" {
		src := fixedDecisionSource(p, fixedDecision)
		report.Stages = append(report.Stages, StageTrace{
			Stage:   "fixed",
			Kind:    "fixed",
			Outcome: "blocked",
			Source:  src,
			Reason:  fixedDecision,
		})
		report.Result.Decision = fixedDecision
		report.Result.Stage = "fixed"
		report.Result.Source = src
		report.Result.Reason = fixedDecision
		stopped = true
		stoppedAt = "fixed"
	} else {
		report.Stages = append(report.Stages, StageTrace{
			Stage:   "fixed",
			Kind:    "fixed",
			Outcome: "passed",
			Detail:  "Client " + ip.String(),
		})
	}

	canContinueStages := !p.Invalid && ip.IsValid()
	if !stopped {
		if contains(p.exempt, ip) {
			report.Stages = append(report.Stages, StageTrace{
				Stage:   "exception",
				Kind:    "fixed",
				Outcome: "bypassed",
				Source:  "*",
				Reason:  "global address exception",
			})
			report.Result.Decision = "global address exception"
			report.Result.Stage = "exception"
			report.Result.Source = "*"
			report.Result.Reason = "global address exception"
			stopped = true
			stoppedAt = "exception"
		} else {
			report.Stages = append(report.Stages, StageTrace{
				Stage:   "exception",
				Kind:    "fixed",
				Outcome: "passed",
			})
		}
	} else {
		report.Stages = append(report.Stages, StageTrace{
			Stage:   "exception",
			Kind:    "fixed",
			Outcome: "skipped",
			Detail:  "Not evaluated after " + stoppedAt,
		})
	}

	if !stopped {
		if left, detectOnly := e.checkBan(p, input.Environment, input.App, ip, now); left > 0 {
			banScope := scope(input.Environment, input.App)
			outcome := "blocked"
			reason := "temporary ban"
			if detectOnly {
				outcome = "detected"
				reason = "temporary ban (detect)"
			}
			report.Stages = append(report.Stages, StageTrace{
				Stage:        "blocklist",
				Kind:         "fixed",
				Outcome:      outcome,
				Source:       banScope,
				Reason:       reason,
				ResetSeconds: left,
			})
			if !detectOnly {
				report.Result.Decision = "temporary ban"
				report.Result.Stage = "blocklist"
				report.Result.Source = banScope
				report.Result.Reason = "temporary ban"
				stopped = true
			}
			stoppedAt = "blocklist"
		} else {
			report.Stages = append(report.Stages, StageTrace{
				Stage:   "blocklist",
				Kind:    "fixed",
				Outcome: "passed",
			})
		}
	} else {
		report.Stages = append(report.Stages, StageTrace{
			Stage:   "blocklist",
			Kind:    "fixed",
			Outcome: "skipped",
			Detail:  "Not evaluated after " + stoppedAt,
		})
	}

	appScope := scope(input.Environment, input.App)
	for _, stage := range p.Stages {
		if stopped && (!input.TraceAll || !canContinueStages) {
			report.Stages = append(report.Stages, StageTrace{
				Stage:   stage,
				Kind:    "stage",
				Outcome: "skipped",
				Detail:  "Not evaluated after " + stoppedAt,
			})
			continue
		}

		trace := e.simulateStage(p, stage, ip, verb, pathPart, appScope, req, now, &report.Result)
		report.Stages = append(report.Stages, trace)

		if !stopped && trace.Outcome == "blocked" {
			report.Result.Decision = trace.Reason
			report.Result.Stage = stage
			report.Result.Source = trace.Source
			report.Result.Reason = trace.Reason
			stopped = true
			stoppedAt = stage
		}
	}

	if !stopped {
		if p.preflight(req) {
			rec := httptest.NewRecorder()
			p.prepare(rec, req)
			if !p.permitPreflight(rec, req) {
				src := p.source("origins")
				report.Stages = append(report.Stages, StageTrace{
					Stage:   "cors",
					Kind:    "fixed",
					Outcome: "blocked",
					Source:  src,
					Reason:  "CORS restriction",
				})
				report.Result.Decision = "CORS restriction"
				report.Result.Stage = "cors"
				report.Result.Source = src
				report.Result.Reason = "CORS restriction"
			} else {
				src := p.source("origins")
				report.Stages = append(report.Stages, StageTrace{
					Stage:   "cors",
					Kind:    "fixed",
					Outcome: "passed",
					Source:  src,
					Reason:  "CORS preflight",
				})
				report.Result.Decision = "CORS preflight"
				report.Result.Stage = "cors"
				report.Result.Source = src
				report.Result.Reason = "CORS preflight"
			}
		} else if report.Result.Threshold > 0 && report.Result.Score >= report.Result.Threshold {
			if report.Result.Stage == "bot" {
				report.Result.Decision = "allowed with bot detection"
				report.Result.Source = p.source("botMode")
				if report.Result.Reason == "" {
					report.Result.Reason = "bot match"
				}
			} else {
				report.Result.Decision = "allowed with WAF detection"
				report.Result.Stage = "waf"
				report.Result.Source = p.source("waf")
				if report.Result.Reason == "" {
					report.Result.Reason = "WAF match"
				}
			}
		}
	}

	return report
}

func (e *Engine) simulateStage(p *policy, stage string, ip netip.Addr, verb, pathPart, appScope string, req *http.Request, now time.Time, result *SampleResult) StageTrace {
	trace := StageTrace{Stage: stage, Kind: "stage", Outcome: "passed"}
	switch stage {
	case "address":
		if field, reason := p.evalAddress(ip); reason != "" {
			trace.Outcome = "blocked"
			trace.Source = p.source(field)
			trace.Reason = reason
		}
	case "method":
		if field, reason := p.evalMethod(verb); reason != "" {
			trace.Outcome = "blocked"
			trace.Source = p.source(field)
			trace.Reason = reason
		}
	case "path":
		if field, reason := p.evalPath(verb, pathPart); reason != "" {
			trace.Outcome = "blocked"
			trace.Source = p.source(field)
			trace.Reason = reason
		}
	case "country":
		field, reason, _, match := e.evalCountry(p, ip)
		if match != "" {
			result.CountryMatch = match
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
	case "rate":
		cleared := false
		if p.hasChallengeRule() {
			clientHashes := e.rates.clientKeyHashes(appScope, ip, now)
			cleared = e.challenge.hasValidClearance(req, appScope, clientHashes, now)
		}
		peek := e.rates.peek(req, p, ip, verb, now, appScope, pathPart, cleared)
		if !peek.configured {
			trace.Outcome = "skipped"
			trace.Detail = "No rate limit configured"
			return trace
		}
		trace.Limit = peek.limit
		trace.Remaining = peek.remaining
		trace.ResetSeconds = peek.reset
		trace.Source = p.source(peek.field)
		if peek.field == "pathLimits" && peek.matched.limit > 0 {
			trace.Detail = "Path " + peek.matched.prefix
		}
		switch peek.action {
		case "block":
			trace.Outcome = "blocked"
			trace.Reason = "rate limit"
		case "challenge":
			trace.Outcome = "blocked"
			if isBrowserChallengeEligible(req) && !p.preflight(req) {
				trace.Reason = "rate challenge"
			} else {
				trace.Reason = "rate limit"
			}
		case "detect":
			trace.Outcome = "detected"
			trace.Reason = "rate limit detect"
		}
	case "bot":
		trace.Threshold = p.BotThreshold
		if p.BotMode == "off" {
			trace.Outcome = "skipped"
			trace.Source = p.source("botMode")
			trace.Detail = "Bot mitigation is off"
			return trace
		}
		if p.botExcluded(pathPart) {
			trace.Outcome = "skipped"
			trace.Source = p.source("botExclude")
			trace.Detail = "Path excluded from bot mitigation"
			return trace
		}
		if label, ok := p.matchBotException(verb, pathPart, ip, req.Header); ok {
			trace.Outcome = "bypassed"
			trace.Source = p.source("botExceptions")
			trace.Detail = "Bot exception · " + label
			return trace
		}
		ua := req.Header.Get("User-Agent")
		if verified := e.matchVerifiedBot(req.Context(), p, ip, ua); verified != "" {
			trace.Outcome = "bypassed"
			trace.Source = p.source("verifiedBots")
			trace.Detail = "Verified bot · " + verified
			return trace
		}
		matches, score := scoreBot(req, ua)
		trace.Score = score
		trace.Matches = matches
		trace.Source = p.source("botMode")
		trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", score, p.BotThreshold, p.BotMode)
		if score >= p.BotThreshold {
			if result.Score == 0 && len(result.Matches) == 0 {
				result.Score = score
				result.Threshold = p.BotThreshold
				result.Matches = matches
			}
			switch p.BotMode {
			case "detect":
				trace.Outcome = "detected"
				trace.Reason = "bot match"
				if result.Stage == "" {
					result.Stage = "bot"
					result.Source = p.source("botMode")
					result.Reason = "bot match"
				}
			case "throttle":
				trace.Outcome = "blocked"
				trace.Source = p.source("botThrottlePerMinute")
				trace.Reason = "bot throttle"
			case "challenge":
				trace.Outcome = "blocked"
				if isHTMLRequest(req) {
					trace.Reason = "bot challenge"
				} else {
					trace.Source = p.source("botThrottlePerMinute")
					trace.Reason = "bot throttle"
				}
			case "block":
				trace.Outcome = "blocked"
				trace.Reason = "bot block"
			}
		}
	case "waf":
		res := p.evalWAF(verb, pathPart, ip, req, nil, "", "")
		trace.Threshold = res.threshold
		if res.skipped {
			trace.Outcome = "skipped"
			trace.Source = p.source(res.skipField)
			trace.Detail = res.skipNote
			return trace
		}
		trace.Score = res.score
		trace.Matches = res.matches
		trace.Source = p.source("waf")
		if len(res.matches) > 0 || res.score > 0 || res.interrupted {
			result.Score = res.score
			result.Threshold = res.threshold
			result.Matches = res.matches
			if result.Reason == "" {
				result.Reason = res.reason
			}
		}
		if res.blocked {
			trace.Outcome = "blocked"
			trace.Reason = res.reason
			trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
		} else if res.challenge {
			trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
			switch {
			case p.challengeDisposition(verb, req) == "challenge":
				trace.Outcome = "blocked"
				trace.Reason = "WAF challenge"
			case p.challengeDisposition(verb, req) == "block":
				trace.Outcome = "blocked"
				trace.Reason = "WAF block"
			default:
				trace.Outcome = "detected"
				trace.Reason = "WAF challenge fallback"
			}
		} else if len(res.matches) > 0 || res.score > 0 || res.interrupted {
			trace.Outcome = "detected"
			trace.Reason = res.reason
			trace.Detail = fmt.Sprintf("Score %d / %d (%s mode)", res.score, res.threshold, p.WAF)
		} else {
			trace.Detail = fmt.Sprintf("Score 0 / %d (%s mode)", res.threshold, p.WAF)
		}
	}
	return trace
}
