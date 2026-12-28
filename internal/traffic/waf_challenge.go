package traffic

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	challengeVerifyPath  = "/.well-known/neosco-challenge"
	challengeSolveWindow = 5 * time.Minute
)

func (e *Engine) issueChallengeToken(env, app string, ip netip.Addr, difficulty int, now time.Time) string {
	return e.challenge.issueToken(challengeKindWAF, scope(env, app), ip, difficulty, challengeSolveWindow, now)
}

func (e *Engine) verifyChallengeSolution(env, app string, ip netip.Addr, minDifficulty int, token, nonce string, now time.Time) bool {
	return e.challenge.verifySolution(challengeKindWAF, scope(env, app), ip, minDifficulty, token, nonce, now)
}

func (e *Engine) issueClearanceValue(env, app string, ip netip.Addr, ttlMinutes int, now time.Time) string {
	ttl := clampClearanceTTL(challengeKindWAF, time.Duration(ttlMinutes)*time.Minute)
	if ttlMinutes <= 0 {
		ttl = time.Duration(ttlMinutes) * time.Minute
	}
	return e.challenge.issueClearanceValue(challengeKindWAF, scope(env, app), ip, ttl, now)
}

func (e *Engine) hasValidClearance(r *http.Request, env, app string, ip netip.Addr, now time.Time) bool {
	return e.challenge.hasValidClearance(r, challengeKindWAF, scope(env, app), ip, maxWAFChallengeTTL, now)
}

func isSafeRelativeRedirect(target string) bool {
	if target == "" || target[0] != '/' {
		return false
	}
	if strings.HasPrefix(target, "//") || strings.ContainsAny(target, "\\\r\n\x00") {
		return false
	}
	return true
}

func isSecureRequest(r *http.Request, p *policy, peer string) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if p == nil {
		return false
	}
	peerIP, err := netip.ParseAddr(peer)
	if err == nil && contains(p.trusted, peerIP.Unmap()) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return false
}

func challengeActionPath(fullPath, rest string) string {
	prefix := fullPath
	if rest != "" {
		prefix = strings.TrimSuffix(fullPath, "/"+rest)
	}
	prefix = strings.TrimSuffix(prefix, "/")
	action := prefix + challengeVerifyPath
	if !isSafeRelativeRedirect(action) {
		return challengeVerifyPath
	}
	return action
}

func (e *Engine) writeChallengePage(w http.ResponseWriter, r *http.Request, env, app, rest string, ip netip.Addr, p *policy, now time.Time) {
	cspNonce := writeChallengeHeaders(w)

	token := e.issueChallengeToken(env, app, ip, p.ChallengeDifficulty, now)
	action := challengeActionPath(r.URL.Path, rest)
	returnTo := r.URL.RequestURI()
	if !isSafeRelativeRedirect(returnTo) {
		returnTo = "/"
	}

	w.WriteHeader(http.StatusForbidden)
	if r.Method == "HEAD" {
		return
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Checking your browser</title>
<style nonce="%s">
body{font-family:system-ui,-apple-system,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f8fafc;color:#0f172a}
main{max-width:28rem;padding:2rem;background:#fff;border:1px solid #e2e8f0;border-radius:0.75rem;box-shadow:0 1px 3px rgba(15,23,42,.08)}
h1{margin:0 0 .75rem;font-size:1.25rem}
p{margin:0 0 1rem;line-height:1.5;color:#475569}
#status{font-weight:600;color:#0f172a}
</style>
</head>
<body>
<main>
<h1>Verifying your browser</h1>
<p>This application uses a local Proof-of-Work check before continuing. No external services are contacted.</p>
<p id="status" role="status">Solving security challenge…</p>
<form id="pow-form" method="POST" action="%s">
<input type="hidden" name="token" id="pow-token" value="%s">
<input type="hidden" name="nonce" id="pow-nonce" value="">
<input type="hidden" name="redirect" value="%s">
<noscript><p>JavaScript with WebCrypto is required to complete this verification.</p></noscript>
</form>
</main>
<script nonce="%s">
(async function(){
  var status = document.getElementById("status");
  var token = document.getElementById("pow-token").value;
  var parts = token.split(".");
  var seed = parts[0];
  var bits = parseInt(parts[2], 10);
  if (!window.crypto || !window.crypto.subtle) {
    status.textContent = "WebCrypto is unavailable in this browser context.";
    return;
  }
  var enc = new TextEncoder();
  var full = Math.floor(bits / 8);
  var rem = bits %% 8;
  var mask = rem > 0 ? (0xff << (8 - rem)) & 0xff : 0;
  function ok(buf) {
    var b = new Uint8Array(buf);
    for (var i = 0; i < full; i++) { if (b[i] !== 0) return false; }
    if (rem > 0 && (b[full] & mask) !== 0) return false;
    return true;
  }
  for (var n = 0; ; n++) {
    var digest = await crypto.subtle.digest("SHA-256", enc.encode(seed + ":" + n));
    if (ok(digest)) {
      document.getElementById("pow-nonce").value = String(n);
      status.textContent = "Verification complete. Redirecting…";
      document.getElementById("pow-form").submit();
      return;
    }
    if ((n & 255) === 255) {
      await new Promise(function(r){ setTimeout(r, 0); });
    }
  }
})();
</script>
</body>
</html>`,
		cspNonce,
		html.EscapeString(action),
		html.EscapeString(token),
		html.EscapeString(returnTo),
		cspNonce,
	)
	_, _ = io.WriteString(w, page)
}

func (e *Engine) handleChallengeVerify(w http.ResponseWriter, r *http.Request, env, app string, ip netip.Addr, peer string, p *policy, event *Event, now time.Time) {
	w.Header().Set("Cache-Control", "no-store")
	event.Stage = "waf"
	event.Source = p.source("waf")
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		event.Action = "challenged"
		event.Reason = "challenge method not allowed"
		event.Status = http.StatusMethodNotAllowed
		e.Pages.Write(w, r, env, app, http.StatusMethodNotAllowed, false)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		event.Action = "challenged"
		event.Reason = "challenge failed"
		event.Status = http.StatusForbidden
		e.Pages.Write(w, r, env, app, http.StatusForbidden, false)
		return
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		event.Action = "challenged"
		event.Reason = "challenge failed"
		event.Status = http.StatusForbidden
		e.Pages.Write(w, r, env, app, http.StatusForbidden, false)
		return
	}
	token := form.Get("token")
	nonce := form.Get("nonce")
	target := form.Get("redirect")
	if !isSafeRelativeRedirect(target) {
		target = "/"
	}
	if !e.verifyChallengeSolution(env, app, ip, p.ChallengeDifficulty, token, nonce, now) {
		event.Action = "challenged"
		event.Reason = "challenge failed"
		event.Status = http.StatusForbidden
		e.Pages.Write(w, r, env, app, http.StatusForbidden, false)
		return
	}
	ttl := time.Duration(p.ChallengeTTL) * time.Minute
	http.SetCookie(w, e.challenge.issueClearanceCookie(r, p, peer, challengeKindWAF, scope(env, app), ip, ttl, now))
	event.Action = "allowed"
	event.Reason = "challenge verified"
	event.Status = http.StatusSeeOther
	http.Redirect(w, r, target, http.StatusSeeOther)
}
