package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	challengeVerifyPath  = "/.well-known/neosco-challenge"
	challengeCookieHTTP  = "neosco_waf_clear"
	challengeCookieHTTPS = "__Host-neosco_waf_clear"
	challengeSolveWindow = 5 * time.Minute
)

func (e *Engine) challengeSecret() []byte {
	e.challengeOnce.Do(func() {
		_, _ = rand.Read(e.challengeKey[:])
	})
	return e.challengeKey[:]
}

func (e *Engine) signChallenge(parts ...string) string {
	mac := hmac.New(sha256.New, e.challengeSecret())
	for i, part := range parts {
		if i > 0 {
			mac.Write([]byte{0})
		}
		mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func (e *Engine) verifyMAC(expectedHex string, parts ...string) bool {
	got, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(e.signChallenge(parts...))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func (e *Engine) issueChallengeToken(env, app string, ip netip.Addr, difficulty int, now time.Time) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	seed := hex.EncodeToString(raw[:])
	exp := strconv.FormatInt(now.Add(challengeSolveWindow).Unix(), 10)
	diff := strconv.Itoa(difficulty)
	mac := e.signChallenge("pow", scope(env, app), ip.String(), seed, exp, diff)
	return seed + "." + exp + "." + diff + "." + mac
}

func hasLeadingZeroBits(sum [32]byte, bits int) bool {
	if bits <= 0 {
		return true
	}
	if bits > 256 {
		return false
	}
	full := bits / 8
	rem := bits % 8
	for i := range full {
		if sum[i] != 0 {
			return false
		}
	}
	if rem > 0 {
		mask := byte(0xff << (8 - rem))
		if sum[full]&mask != 0 {
			return false
		}
	}
	return true
}

func (e *Engine) verifyChallengeSolution(env, app string, ip netip.Addr, minDifficulty int, token, nonce string, now time.Time) bool {
	if nonce == "" || len(nonce) > 64 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return false
	}
	seed, expRaw, diffRaw, macHex := parts[0], parts[1], parts[2], parts[3]
	if len(seed) != 32 {
		return false
	}
	exp, err := strconv.ParseInt(expRaw, 10, 64)
	if err != nil || now.Unix() > exp {
		return false
	}
	diff, err := strconv.Atoi(diffRaw)
	if err != nil || diff < minDifficulty || diff < 1 || diff > 24 {
		return false
	}
	if !e.verifyMAC(macHex, "pow", scope(env, app), ip.String(), seed, expRaw, diffRaw) {
		return false
	}
	sum := sha256.Sum256([]byte(seed + ":" + nonce))
	return hasLeadingZeroBits(sum, diff)
}

func (e *Engine) issueClearanceValue(env, app string, ip netip.Addr, ttlMinutes int, now time.Time) string {
	exp := strconv.FormatInt(now.Add(time.Duration(ttlMinutes)*time.Minute).Unix(), 10)
	mac := e.signChallenge("clear", scope(env, app), ip.String(), exp)
	return exp + "." + mac
}

func (e *Engine) hasValidClearance(r *http.Request, env, app string, ip netip.Addr, now time.Time) bool {
	if r == nil || !ip.IsValid() {
		return false
	}
	for _, name := range []string{challengeCookieHTTPS, challengeCookieHTTP} {
		c, err := r.Cookie(name)
		if err != nil || c.Value == "" {
			continue
		}
		expRaw, macHex, ok := strings.Cut(c.Value, ".")
		if !ok {
			continue
		}
		exp, err := strconv.ParseInt(expRaw, 10, 64)
		if err != nil || now.Unix() > exp {
			continue
		}
		if e.verifyMAC(macHex, "clear", scope(env, app), ip.String(), expRaw) {
			return true
		}
	}
	return false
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
	if r.TLS != nil {
		return true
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
	var nonceBytes [16]byte
	_, _ = rand.Read(nonceBytes[:])
	cspNonce := hex.EncodeToString(nonceBytes[:])

	token := e.issueChallengeToken(env, app, ip, p.ChallengeDifficulty, now)
	action := challengeActionPath(r.URL.Path, rest)
	returnTo := r.URL.RequestURI()
	if !isSafeRelativeRedirect(returnTo) {
		returnTo = "/"
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Add("Vary", "Accept")
	h.Set("Content-Security-Policy", fmt.Sprintf(
		"default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
		cspNonce, cspNonce,
	))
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
		e.Pages.Write(w, r, env, app, http.StatusMethodNotAllowed, false)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		event.Action = "challenged"
		event.Reason = "challenge failed"
		e.Pages.Write(w, r, env, app, http.StatusForbidden, false)
		return
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		event.Action = "challenged"
		event.Reason = "challenge failed"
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
		e.Pages.Write(w, r, env, app, http.StatusForbidden, false)
		return
	}
	secure := isSecureRequest(r, p, peer)
	cookieName := challengeCookieHTTP
	if secure {
		cookieName = challengeCookieHTTPS
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    e.issueClearanceValue(env, app, ip, p.ChallengeTTL, now),
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   p.ChallengeTTL * 60,
	})
	event.Action = "allowed"
	event.Reason = "challenge verified"
	http.Redirect(w, r, target, http.StatusSeeOther)
}
