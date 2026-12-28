package traffic

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func contains(ranges []netip.Prefix, ip netip.Addr) bool {
	for _, prefix := range ranges {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Walk from the peer towards the client. Ignore the untrusted part of the chain.
func (p *policy) client(peer, forwarded string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(peer)
	if err != nil {
		return ip, false
	}
	ip = ip.Unmap()
	if !contains(p.trusted, ip) {
		return ip, !p.RequireProxy
	}
	if forwarded == "" {
		return ip, !p.RequireProxy
	}
	chain := strings.Split(forwarded, ",")
	if len(chain) > 32 {
		return ip, false
	}
	for i := len(chain) - 1; i >= 0 && contains(p.trusted, ip); i-- {
		ip, err = netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil || ip.Zone() != "" {
			return ip, false
		}
		ip = ip.Unmap()
	}
	return ip, true
}
func (p *policy) fixed(peer, forwarded string, urlSize int, bodySize int64) (netip.Addr, string) {
	ip, ok := p.client(peer, forwarded)
	switch {
	case p.Invalid:
		return ip, "invalid policy"
	case !ok:
		return ip, "untrusted proxy"
	case urlSize > p.URLBytes:
		return ip, "URL limit"
	case p.BodyBytes > 0 && bodySize > p.BodyBytes:
		return ip, "body limit"
	}
	return ip, "allowed"
}

func (e *Engine) Admit(w http.ResponseWriter, r *http.Request, env, app, rest string) *Admission {
	p := e.lookup(env, app)
	p.prepare(w, r)
	verb := r.Method
	if p.preflight(r) {
		verb = r.Header.Get("Access-Control-Request-Method")
	}
	peer, port, _ := net.SplitHostPort(r.RemoteAddr)
	ip, decision := p.fixed(peer, strings.Join(r.Header.Values("X-Forwarded-For"), ","), len(r.URL.RequestURI()), r.ContentLength)
	if headerSize(r) > p.HeaderBytes {
		decision = "header limit"
	}
	event := Event{
		Environment: env,
		App:         app,
		Action:      "blocked",
		Reason:      decision,
		Method:      r.Method,
		Path:        cleanEventPath("/" + rest),
		Host:        sanitizeHost(r.Host),
	}
	defer func() {
		if event.Country == "" && ip.IsValid() {
			event.Country = e.countryForIP(ip)
		}
		e.recordEvent(event, ip, time.Now())
	}()
	reject := func(code int, reason string) *Admission {
		event.Reason = reason
		event.Status = code
		w.Header().Set("Cache-Control", "no-store")
		e.Pages.Write(w, r, env, app, code, false)
		return nil
	}
	if decision != "allowed" {
		return reject(refusalCode(w, p, decision), decision)
	}
	key := scope(env, app)
	if !e.concurrent.reserve(key, p.InFlight) {
		w.Header().Set("Retry-After", "1")
		return reject(503, "in-flight limit")
	}
	admission := &Admission{
		engine: e,
		key:    key,
		env:    env,
		app:    app,
		ip:     ip,
		method: event.Method,
		path:   event.Path,
		host:   event.Host,
		policy: p,
	}
	keep := false
	defer func() {
		if !keep {
			admission.Close()
		}
	}()
	if "/"+rest == challengeVerifyPath {
		now := time.Now()
		if !e.preVerifyChallenge(w, r, p, env, app, rest, key, verb, ip, &event, now, reject) {
			return nil
		}
		e.handleChallengeVerify(w, r, env, app, ip, peer, p, &event, now)
		return nil
	}
	if p.hasChallengeRule() && isChallengeSubmission(r) {
		now := time.Now()
		if !e.preVerifyChallenge(w, r, p, env, app, rest, key, verb, ip, &event, now, reject) {
			return nil
		}
		if e.challenge.handleRateSubmission(w, r, p, peer, key, ip, now) {
			event.Action = "allowed"
			event.Stage = "rate"
			event.Source = p.source("rateRules")
			event.Reason = "challenge passed"
			event.Status = http.StatusSeeOther
			return nil
		}
		event.Stage = "rate"
		event.Source = p.source("rateRules")
		return reject(403, "challenge failed")
	}
	if p.BotMode == "challenge" {
		if tok, sol := r.Header.Get(botChallengeHeaderTok), r.Header.Get(botChallengeHeaderSol); tok != "" || sol != "" {
			now := time.Now()
			if !e.preVerifyChallenge(w, r, p, env, app, rest, key, verb, ip, &event, now, reject) {
				return nil
			}
			event.Stage, event.Source = "bot", p.source("botMode")
			if e.verifyBotChallengeSolution(env, app, ip, p.BotChallengeDifficulty, tok, sol, now) {
				e.issueBotClearanceCookie(w, r, p, peer, env, app, ip, now)
				event.Action = "allowed"
				event.Reason = "bot challenge passed"
				event.Status = http.StatusNoContent
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusNoContent)
				return nil
			}
			return reject(http.StatusForbidden, "bot challenge failed")
		}
	}
	if p.BodyBytes > 0 && r.Body != nil && r.Body != http.NoBody && !isProtocolUpgrade(r) {
		r.Body = http.MaxBytesReader(w, r.Body, p.BodyBytes)
	}
	eval := evaluation{ip: ip, method: verb, path: "/" + rest, event: &event, req: r, writer: w}
	if result := e.evaluate(p, &eval); result != "allowed" {
		if result == "WAF challenge" {
			event.Action = "challenged"
			event.Reason = result
			event.Status = 403
			e.writeChallengePage(w, r, env, app, rest, ip, p, time.Now())
			return nil
		}
		if result == "bot challenge" {
			event.Action = "challenged"
			event.Reason = result
			event.Status = http.StatusTooManyRequests
			e.writeBotChallenge(w, r, p, env, app, ip, time.Now())
			return nil
		}
		if result == "rate challenge" {
			now := time.Now()
			event.Action = "challenged"
			event.Reason = result
			event.Status = http.StatusTooManyRequests
			e.challenge.writeRateInterstitial(w, r, key, ip, now)
			return nil
		}
		return reject(refusalCode(w, p, result), result)
	}
	if p.preflight(r) {
		if !p.permitPreflight(w, r) {
			return reject(403, "CORS restriction")
		}
		event.Action = "allowed"
		event.Reason = "CORS preflight"
		event.Status = http.StatusNoContent
		w.WriteHeader(204)
		return nil
	}
	event.Action = "allowed"
	event.Status = http.StatusOK
	if (event.Threshold > 0 && event.Score >= event.Threshold) || eval.detected {
		event.Action = "detected"
	}
	admission.rateTargets = eval.rateTargets
	r.RemoteAddr = net.JoinHostPort(ip.String(), port)
	for _, name := range []string{"Forwarded", "X-Real-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Prefix"} {
		r.Header.Del(name)
	}
	keep = true
	return admission
}

func (e *Engine) preVerifyChallenge(
	w http.ResponseWriter,
	r *http.Request,
	p *policy,
	env, app, rest, key, verb string,
	ip netip.Addr,
	event *Event,
	now time.Time,
	reject func(int, string) *Admission,
) bool {
	if contains(p.exempt, ip) {
		return true
	}
	if left, _ := e.checkBan(p, env, app, ip, now); left > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(left, 10))
		event.Stage, event.Source = "blocklist", key
		reject(http.StatusForbidden, "temporary ban")
		return false
	}
	if field, reason := p.evalAddress(ip); reason != "" {
		event.Stage, event.Source = "address", p.source(field)
		reject(http.StatusForbidden, reason)
		return false
	}
	if field, reason, code, _ := e.evalCountry(p, ip); reason != "" {
		if code != "" && code != "unmapped" {
			event.Country = code
		}
		event.Stage, event.Source = "country", p.source(field)
		reject(http.StatusForbidden, reason)
		return false
	}
	outcome := e.rates.evaluateHardRate(w, r, p, ip, verb, now, key, "/"+rest)
	if outcome.action == "block" {
		event.Stage, event.Source = "rate", p.source(outcome.field)
		reject(http.StatusTooManyRequests, "rate limit")
		return false
	}
	return true
}

func refusalCode(w http.ResponseWriter, p *policy, decision string) int {
	switch decision {
	case "invalid policy":
		return 503
	case "rate limit", "bot rate limit":
		return 429
	case "header limit":
		return 431
	case "URL limit":
		return 414
	case "body limit", "body truncated", "decompressed overflow":
		return 413
	case "length required":
		return 411
	case "unsupported content encoding":
		return 415
	case "method restriction":
		w.Header().Set("Allow", strings.Join(p.Methods, ", "))
		return 405
	default:
		return 403
	}
}
