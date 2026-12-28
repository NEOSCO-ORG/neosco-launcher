package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
	if strings.ContainsAny(sample.ContentType, "\r\n") || strings.ContainsAny(sample.Forwarded, "\r\n") || strings.ContainsAny(sample.UserAgent, "\r\n") {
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
	if sample.Forwarded != "" {
		req.Header.Add("X-Forwarded-For", sample.Forwarded)
	}
	if sample.UserAgent != "" && len(req.Header.Values("User-Agent")) == 0 {
		req.Header.Set("User-Agent", sample.UserAgent)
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
		Result: SampleResult{
			Decision:     "allowed",
			MatchedLimit: p.formatMatchedLimit(verb, pathPart),
		},
		Stages: make([]StageTrace, 0, len(p.Stages)+4),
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
		report.Stages = append(report.Stages,
			StageTrace{
				Stage:   "exception",
				Kind:    "fixed",
				Outcome: "skipped",
				Detail:  "Not evaluated after fixed",
			},
			StageTrace{
				Stage:   "blocklist",
				Kind:    "fixed",
				Outcome: "skipped",
				Detail:  "Not evaluated after fixed",
			},
		)
	} else {
		report.Stages = append(report.Stages, StageTrace{
			Stage:   "fixed",
			Kind:    "fixed",
			Outcome: "passed",
			Detail:  "Client " + ip.String(),
		})
	}

	canContinueStages := !p.Invalid && ip.IsValid()
	ev := Event{
		Environment: input.Environment,
		App:         input.App,
	}
	eval := evaluation{
		ip:        ip,
		method:    verb,
		path:      pathPart,
		userAgent: req.Header.Get("User-Agent"),
		event:     &ev,
		req:       req,
		now:       now,
		dryRun:    true,
		traceAll:  input.TraceAll && canContinueStages,
		stopped:   stopped,
		stoppedAt: stoppedAt,
		traces:    report.Stages,
	}
	primaryDecision := e.evaluate(p, &eval)
	report.Stages = eval.traces

	report.Result.Score = ev.Score
	report.Result.Threshold = ev.Threshold
	report.Result.Matches = ev.Matches
	report.Result.Exceptions = ev.Exceptions
	report.Result.BodyInspection = ev.BodyInspection
	report.Result.CountryMatch = eval.country
	report.Result.BotMatch = eval.botMatch

	if !stopped {
		if eval.stopped {
			if ev.Stage == "exception" {
				report.Result.Decision = ev.Reason
			} else {
				report.Result.Decision = primaryDecision
			}
			report.Result.Stage = ev.Stage
			report.Result.Source = ev.Source
			report.Result.Reason = ev.Reason
		} else if p.preflight(req) {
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
		} else if eval.detected || (ev.Threshold > 0 && ev.Score >= ev.Threshold && ev.Reason != "challenge cleared") {
			switch ev.Stage {
			case "waf":
				report.Result.Decision = "allowed with WAF detection"
			case "bot":
				report.Result.Decision = "allowed with bot detection"
			case "rate":
				report.Result.Decision = "allowed with rate detection"
			case "blocklist":
				report.Result.Decision = "allowed with temporary ban detection"
			default:
				report.Result.Decision = "allowed with detection"
			}
			report.Result.Stage = ev.Stage
			report.Result.Source = ev.Source
			report.Result.Reason = ev.Reason
		} else if ev.Reason == "challenge cleared" {
			report.Result.Decision = "allowed"
			report.Result.Stage = ev.Stage
			report.Result.Source = ev.Source
			report.Result.Reason = ev.Reason
		} else if ev.Reason != "" {
			report.Result.Reason = ev.Reason
		}
	}

	return report
}
