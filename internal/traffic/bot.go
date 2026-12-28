package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	botClearanceCookie     = "__neosco_clearance"
	botClearanceTTL        = 15 * time.Minute
	botChallengeTTL        = 2 * time.Minute
	botChallengeDifficulty = 12 // leading zero bits in SHA-256 (~4096 hashes, <20ms in browser)
	botChallengeHeaderTok  = "X-Neosco-Challenge-Token"
	botChallengeHeaderSol  = "X-Neosco-Challenge-Solution"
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

type BotException struct {
	ID      string   `json:"id,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
	Headers []string `json:"headers,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

type botException struct {
	label   string
	paths   []pathMatcher
	methods []string
	headers []string
	sources []netip.Prefix
}

func botExceptionEqual(a, b BotException) bool {
	return a.ID == b.ID &&
		slices.Equal(a.Paths, b.Paths) &&
		slices.Equal(a.Methods, b.Methods) &&
		slices.Equal(a.Headers, b.Headers) &&
		slices.Equal(a.Sources, b.Sources)
}

func weakerBotExceptions(old, next []BotException) bool {
	for _, ex := range next {
		if !slices.ContainsFunc(old, func(o BotException) bool { return botExceptionEqual(o, ex) }) {
			return true
		}
	}
	return false
}

func (p *policy) compileBot() error {
	if !slices.Contains(botModes, p.BotMode) ||
		p.BotThreshold < 1 || p.BotThreshold > 100 ||
		p.BotThrottlePerMinute < 1 || p.BotThrottlePerMinute > 1000000 ||
		p.BotBanAfter < 0 || p.BotBanAfter > 10000 ||
		len(p.BotExclude) > 64 ||
		len(p.BotExceptions) > 64 {
		return ErrPolicy
	}
	for _, v := range p.BotExclude {
		if len(v) == 0 || len(v) > 256 || !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "\x00\t\r\n ?#\\") {
			return ErrPolicy
		}
	}
	p.botExceptions = nil
	for i, ex := range p.BotExceptions {
		if ex.ID != "" && !idPattern.MatchString(ex.ID) {
			return ErrPolicy
		}
		if len(ex.Paths)+len(ex.Methods)+len(ex.Headers)+len(ex.Sources) == 0 {
			return ErrPolicy
		}
		compiledPaths, err := compileExceptionPaths(ex.Paths)
		if err != nil {
			return ErrPolicy
		}
		for _, m := range ex.Methods {
			if !method.MatchString(m) {
				return ErrPolicy
			}
		}
		var headers []string
		for _, name := range ex.Headers {
			if name == "" || len(name) > 128 || !wafHeaderNamePattern.MatchString(name) {
				return ErrPolicy
			}
			canon := http.CanonicalHeaderKey(name)
			if !slices.Contains(headers, canon) {
				headers = append(headers, canon)
			}
		}
		sources, err := prefixes(ex.Sources)
		if err != nil {
			return ErrPolicy
		}
		label := ex.ID
		if label == "" {
			label = "bot-exception-" + strconv.Itoa(i+1)
		}
		p.botExceptions = append(p.botExceptions, botException{
			label:   label,
			paths:   compiledPaths,
			methods: ex.Methods,
			headers: headers,
			sources: sources,
		})
	}
	for _, cls := range p.VerifiedBots {
		if !validBotClass(cls) {
			return ErrPolicy
		}
	}
	return nil
}

func (p *policy) matchBotException(verb, requestPath string, ip netip.Addr, headers http.Header) (string, bool) {
	if len(p.botExceptions) == 0 {
		return "", false
	}
	for i := range p.botExceptions {
		ex := &p.botExceptions[i]
		if len(ex.methods) > 0 && !slices.Contains(ex.methods, verb) {
			continue
		}
		if len(ex.paths) > 0 && !matches(ex.paths, verb, requestPath) {
			continue
		}
		if len(ex.sources) > 0 && (!ip.IsValid() || !contains(ex.sources, ip)) {
			continue
		}
		if len(ex.headers) > 0 {
			if headers == nil {
				continue
			}
			hasHeader := false
			for _, name := range ex.headers {
				if strings.TrimSpace(headers.Get(name)) != "" {
					hasHeader = true
					break
				}
			}
			if !hasHeader {
				continue
			}
		}
		return ex.label, true
	}
	return "", false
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
	scannerTokens = []string{
		"scrapy/",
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
	httpLibraryTokens = []string{
		"curl/",
		"wget/",
		"python-requests",
		"python-urllib",
		"httpx/",
		"aiohttp/",
		"go-http-client",
		"java/",
		"libwww-perl",
		"okhttp/",
		"axios/",
		"node-fetch",
		"undici",
		"postmanruntime",
		"httpie/",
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
	isHTML := isHTMLRequest(r)
	matchedKnownUA := false

	if ua == "" {
		add("bot-missing-ua", 25)
	} else if containsAnyFold(ua, headlessTokens) {
		add("bot-headless-ua", 60)
		matchedKnownUA = true
	} else if containsAnyFold(ua, scannerTokens) {
		add("bot-scanner-ua", 60)
		matchedKnownUA = true
	} else if containsAnyFold(ua, httpLibraryTokens) {
		if isHTML {
			add("bot-automation-ua", 50)
		} else {
			add("bot-automation-ua", 20)
		}
		matchedKnownUA = true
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
		if isBrowserUA || isHTML {
			add("bot-missing-accept-language", 15)
		} else {
			add("bot-missing-accept-language", 5)
		}
	}
	if acceptEnc == "" {
		if isBrowserUA || isHTML {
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
	// HTML-route coherence check for unrecognized non-browser User-Agents missing browser navigation headers.
	if isHTML && !isBrowserUA && !matchedKnownUA && ua != "" && secFetchMode == "" && secFetchSite == "" && (acceptLang == "" || acceptEnc == "") {
		add("bot-non-browser-html", 35)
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
	} else if containsAnyFold(ua, scannerTokens) {
		add("bot-scanner-ua", 60)
	} else if containsAnyFold(ua, httpLibraryTokens) {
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

type botChallengeState struct {
	mu     sync.Mutex
	secret [32]byte
	ready  bool
}

func (e *Engine) botChallengeSecret() []byte {
	e.botChallenge.mu.Lock()
	defer e.botChallenge.mu.Unlock()
	if !e.botChallenge.ready {
		_, _ = rand.Read(e.botChallenge.secret[:])
		e.botChallenge.ready = true
	}
	out := make([]byte, 32)
	copy(out, e.botChallenge.secret[:])
	return out
}

func (e *Engine) signChallengeToken(env, app string, ip netip.Addr, now time.Time) string {
	nonce := rand.Text()
	exp := strconv.FormatInt(now.Add(botChallengeTTL).Unix(), 10)
	payload := nonce + "." + exp
	sig := e.challengeMAC("challenge", env, app, ip, payload)
	return payload + "." + sig
}

func (e *Engine) verifyBotChallengeSolution(env, app string, ip netip.Addr, token, solution string, now time.Time) bool {
	if token == "" || solution == "" || len(token) > 256 || len(solution) > 64 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp < now.Unix() {
		return false
	}
	expected := e.challengeMAC("challenge", env, app, ip, parts[0]+"."+parts[1])
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expected)) != 1 {
		return false
	}
	return botHasLeadingZeroBits(sha256.Sum256([]byte(token+":"+solution)), botChallengeDifficulty)
}

func botHasLeadingZeroBits(sum [32]byte, bits int) bool {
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

func (e *Engine) issueClearanceCookie(w http.ResponseWriter, r *http.Request, env, app string, ip netip.Addr, now time.Time) {
	exp := strconv.FormatInt(now.Add(botClearanceTTL).Unix(), 10)
	sig := e.challengeMAC("clearance", env, app, ip, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     botClearanceCookie,
		Value:    exp + "." + sig,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r != nil && r.TLS != nil,
		MaxAge:   int(botClearanceTTL.Seconds()),
	})
}

func (e *Engine) hasValidBotClearance(r *http.Request, env, app string, ip netip.Addr, now time.Time) bool {
	if r == nil {
		return false
	}
	c, err := r.Cookie(botClearanceCookie)
	if err != nil || c.Value == "" {
		return false
	}
	expStr, sig, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < now.Unix() {
		return false
	}
	expected := e.challengeMAC("clearance", env, app, ip, expStr)
	return subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) == 1
}

func (e *Engine) challengeMAC(kind, env, app string, ip netip.Addr, payload string) string {
	mac := hmac.New(sha256.New, e.botChallengeSecret())
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(env))
	mac.Write([]byte{0})
	mac.Write([]byte(app))
	mac.Write([]byte{0})
	mac.Write(ip.AsSlice())
	mac.Write([]byte{0})
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (e *Engine) writeBotChallenge(w http.ResponseWriter, r *http.Request, env, app string, ip netip.Addr, now time.Time) {
	token := e.signChallengeToken(env, app, ip, now)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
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
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:12vh auto;padding:0 1.5rem;line-height:1.5;color:#111}code{font-size:.9em}</style>
</head>
<body>
<h1>Checking your browser</h1>
<p id="status">Verifying automated-traffic challenge locally…</p>
<noscript><p>JavaScript is required to complete this browser check.</p></noscript>
<script>
(async function(){
  var token = %q;
  var bits = %d;
  var enc = new TextEncoder();
  function ok(buf){
    var b = new Uint8Array(buf), full = bits >> 3, rem = bits & 7;
    for (var i = 0; i < full; i++) if (b[i] !== 0) return false;
    if (rem > 0 && (b[full] & (0xff << (8 - rem))) !== 0) return false;
    return true;
  }
  for (var n = 0; n < 2000000; n++) {
    var sol = String(n);
    var digest = await crypto.subtle.digest("SHA-256", enc.encode(token + ":" + sol));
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
</html>`, html.EscapeString(token), botChallengeDifficulty, botChallengeHeaderTok, botChallengeHeaderSol)
}
