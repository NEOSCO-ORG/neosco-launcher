package traffic

import (
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	botClearanceTTL               = 15 * time.Minute
	botChallengeTTL               = 2 * time.Minute
	defaultBotChallengeDifficulty = 12 // leading zero bits in SHA-256 (~4096 hashes, <20ms in browser)
	botChallengeHeaderTok         = "X-Neosco-Challenge-Token"
	botChallengeHeaderSol         = "X-Neosco-Challenge-Solution"
)

var botModes = []string{"off", "detect", "throttle", "challenge", "block"}

func botModeRank(mode string) int {
	switch mode {
	case "off":
		return 0
	case "detect":
		return 1
	case "throttle":
		return 2
	case "challenge":
		return 3
	case "block":
		return 4
	default:
		return -1
	}
}

func (p *policy) compileBot() error {
	if !slices.Contains(botModes, p.BotMode) ||
		p.BotThreshold < 1 || p.BotThreshold > 100 ||
		p.BotThrottlePerMinute < 1 || p.BotThrottlePerMinute > 1000000 ||
		p.BotBanAfter < 0 || p.BotBanAfter > 10000 ||
		p.BotChallengeDifficulty < 1 || p.BotChallengeDifficulty > 24 ||
		len(p.BotExclude) > 64 {
		return ErrPolicy
	}
	for _, v := range p.BotExclude {
		if len(v) == 0 || len(v) > 256 || !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "\x00\t\r\n ?#\\") {
			return ErrPolicy
		}
	}
	for _, cls := range p.VerifiedBots {
		if !validBotClass(cls) {
			return ErrPolicy
		}
	}
	return nil
}

func (p *policy) botExcluded(requestPath string) bool {
	if len(p.BotExclude) == 0 {
		return false
	}
	clean := path.Clean(requestPath)
	for _, entry := range p.BotExclude {
		if entry == "/" {
			return true
		}
		if strings.HasSuffix(entry, "/") {
			if strings.HasPrefix(requestPath, entry) || strings.HasPrefix(clean+"/", entry) {
				return true
			}
			continue
		}
		if requestPath == entry || clean == entry || strings.HasPrefix(clean, entry+"/") {
			return true
		}
	}
	return false
}

var (
	headlessTokens = []string{
		"headlesschrome",
		"phantomjs",
		"slimerjs",
		"playwright",
		"puppeteer",
		"selenium",
		"webdriver",
		"cypress",
	}
	automationTokens = []string{
		"curl/",
		"wget/",
		"python-requests",
		"python-urllib",
		"httpx/",
		"aiohttp/",
		"scrapy/",
		"go-http-client",
		"java/",
		"libwww-perl",
		"okhttp/",
		"axios/",
		"node-fetch",
		"undici",
		"postmanruntime",
		"httpie/",
		"nikto",
		"sqlmap",
		"nmap",
		"masscan",
		"zgrab",
		"nuclei",
		"gobuster",
		"ffuf",
		"dirbuster",
		"wpscan",
	}
)

func containsAnyFold(s string, tokens []string) bool {
	lower := strings.ToLower(s)
	for _, tok := range tokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func claimsModernChromium(ua string) bool {
	lower := strings.ToLower(ua)
	if !strings.Contains(lower, "mozilla/5.0") {
		return false
	}
	for _, marker := range []string{"chrome/", "edg/"} {
		if idx := strings.Index(lower, marker); idx >= 0 {
			rest := lower[idx+len(marker):]
			majorStr, _, _ := strings.Cut(rest, ".")
			if major, err := strconv.Atoi(majorStr); err == nil && major >= 90 {
				return true
			}
		}
	}
	return false
}

func claimsModernBrowser(ua string) bool {
	if claimsModernChromium(ua) {
		return true
	}
	lower := strings.ToLower(ua)
	if !strings.Contains(lower, "mozilla/5.0") {
		return false
	}
	if idx := strings.Index(lower, "firefox/"); idx >= 0 {
		rest := lower[idx+len("firefox/"):]
		majorStr, _, _ := strings.Cut(rest, ".")
		if major, err := strconv.Atoi(majorStr); err == nil && major >= 90 {
			return true
		}
	}
	if strings.Contains(lower, "safari/") && strings.Contains(lower, "version/") {
		return true
	}
	return false
}

// scoreBot evaluates L7 request headers locally and returns only signal IDs
// and the combined bounded score (0..100). Raw headers and cookies are never
// recorded.
func scoreBot(r *http.Request, sampleUA string) ([]Match, int) {
	if r == nil {
		// Preview mode: only score when the operator supplied a sample User-Agent.
		if strings.TrimSpace(sampleUA) == "" {
			return nil, 0
		}
		return scoreSampleUserAgent(sampleUA)
	}
	var matches []Match
	score := 0
	add := func(id string, pts int) {
		matches = append(matches, Match{ID: id, Score: pts})
		score += pts
	}

	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	accept := strings.TrimSpace(r.Header.Get("Accept"))
	acceptLang := strings.TrimSpace(r.Header.Get("Accept-Language"))
	acceptEnc := strings.TrimSpace(r.Header.Get("Accept-Encoding"))
	secFetchMode := strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))
	secFetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	secChUA := strings.TrimSpace(r.Header.Get("Sec-Ch-Ua"))

	isBrowserUA := claimsModernBrowser(ua)
	isChromiumUA := claimsModernChromium(ua)

	if ua == "" {
		add("bot-missing-ua", 25)
	} else if containsAnyFold(ua, headlessTokens) {
		add("bot-headless-ua", 60)
	} else if containsAnyFold(ua, automationTokens) {
		add("bot-automation-ua", 50)
	} else if len(ua) < 8 {
		add("bot-short-ua", 20)
	}

	if secChUA != "" && containsAnyFold(secChUA, headlessTokens) {
		add("bot-headless-ch-ua", 60)
	}

	if accept == "" {
		if isBrowserUA {
			add("bot-missing-accept", 15)
		} else {
			add("bot-missing-accept", 10)
		}
	}
	if acceptLang == "" {
		if isBrowserUA {
			add("bot-missing-accept-language", 15)
		} else {
			add("bot-missing-accept-language", 5)
		}
	}
	if acceptEnc == "" {
		if isBrowserUA {
			add("bot-missing-accept-encoding", 10)
		} else {
			add("bot-missing-accept-encoding", 5)
		}
	}

	if isBrowserUA && secFetchMode == "" && secFetchSite == "" {
		add("bot-missing-sec-fetch", 25)
	}
	if isChromiumUA && secChUA == "" {
		add("bot-missing-sec-ch-ua", 15)
	}

	// HTTP protocol coherence checks.
	if isBrowserUA && r.ProtoMajor == 1 && r.ProtoMinor == 0 {
		add("bot-protocol-mismatch", 25)
	}
	if r.ProtoMajor >= 2 && headerHasToken(r.Header.Values("Connection"), "close") {
		add("bot-h2-connection-header", 20)
	}
	if isBrowserUA && strings.EqualFold(secFetchMode, "navigate") && accept == "*/*" {
		add("bot-accept-mismatch", 20)
	}

	if score > 100 {
		score = 100
	}
	return matches, score
}

func scoreSampleUserAgent(ua string) ([]Match, int) {
	ua = strings.TrimSpace(ua)
	var matches []Match
	score := 0
	add := func(id string, pts int) {
		matches = append(matches, Match{ID: id, Score: pts})
		score += pts
	}
	if containsAnyFold(ua, headlessTokens) {
		add("bot-headless-ua", 60)
	} else if containsAnyFold(ua, automationTokens) {
		add("bot-automation-ua", 50)
	} else if len(ua) < 8 {
		add("bot-short-ua", 20)
	}
	if score > 100 {
		score = 100
	}
	return matches, score
}

// isHTMLRequest distinguishes browser HTML navigation routes from non-HTML API
// requests so challenge mode does not break JSON/API clients.
func isHTMLRequest(r *http.Request) bool {
	if r == nil {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml")
}

func (e *Engine) verifyBotChallengeSolution(env, app string, ip netip.Addr, minDifficulty int, token, solution string, now time.Time) bool {
	return e.challenge.verifySolution(challengeKindBot, scope(env, app), ip, minDifficulty, token, solution, now)
}

func (e *Engine) issueBotClearanceCookie(w http.ResponseWriter, r *http.Request, p *policy, peer, env, app string, ip netip.Addr, now time.Time) {
	http.SetCookie(w, e.challenge.issueClearanceCookie(r, p, peer, challengeKindBot, scope(env, app), ip, botClearanceTTL, now))
}

func (e *Engine) hasValidBotClearance(r *http.Request, env, app string, ip netip.Addr, now time.Time) bool {
	return e.challenge.hasValidClearance(r, challengeKindBot, scope(env, app), ip, botClearanceTTL, now)
}

func (e *Engine) writeBotChallenge(w http.ResponseWriter, r *http.Request, p *policy, env, app string, ip netip.Addr, now time.Time) {
	diff := p.BotChallengeDifficulty
	if diff <= 0 {
		diff = defaultBotChallengeDifficulty
	}
	token := e.challenge.issueToken(challengeKindBot, scope(env, app), ip, diff, botChallengeTTL, now)
	cspNonce := writeChallengeHeaders(w)
	w.Header().Set("X-Bot-Challenge", "1")
	w.WriteHeader(http.StatusTooManyRequests)
	if r != nil && r.Method == http.MethodHead {
		return
	}
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser…</title>
<style nonce="%s">body{font-family:system-ui,sans-serif;max-width:34rem;margin:12vh auto;padding:0 1.5rem;line-height:1.5;color:#111}code{font-size:.9em}</style>
</head>
<body>
<h1>Checking your browser</h1>
<p id="status">Verifying automated-traffic challenge locally…</p>
<noscript><p>JavaScript is required to complete this browser check.</p></noscript>
<script nonce="%s">
(async function(){
  var token = %q;
  var parts = token.split(".");
  var seed = parts[0];
  var bits = parseInt(parts[2], 10);
  var enc = new TextEncoder();
  function ok(buf){
    var b = new Uint8Array(buf), full = bits >> 3, rem = bits & 7;
    for (var i = 0; i < full; i++) if (b[i] !== 0) return false;
    if (rem > 0 && (b[full] & (0xff << (8 - rem))) !== 0) return false;
    return true;
  }
  for (var n = 0; n < 2000000; n++) {
    var sol = String(n);
    var digest = await crypto.subtle.digest("SHA-256", enc.encode(seed + ":" + sol));
    if (ok(digest)) {
      var res = await fetch(window.location.href, {
        method: "GET",
        credentials: "same-origin",
        headers: {%q: token, %q: sol}
      });
      if (res.ok || res.status === 204) {
        window.location.reload();
        return;
      }
      break;
    }
  }
  document.getElementById("status").textContent = "Verification failed. Please reload to try again.";
})();
</script>
</body>
</html>`, cspNonce, cspNonce, html.EscapeString(token), botChallengeHeaderTok, botChallengeHeaderSol)
}
