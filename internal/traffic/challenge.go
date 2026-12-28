package traffic

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	challengeKindWAF  = "waf"
	challengeKindRate = "rate"
	challengeKindBot  = "bot"

	defaultChallengeDifficulty = 14 // ~16k SHA-256 hashes (<100ms in modern browsers)
	challengeTokenTTL          = 2 * time.Minute
	clearanceCookieTTL         = 5 * time.Minute
	maxWAFChallengeTTL         = 60 * time.Minute
	challengeQueryParam        = "__neosco_challenge"
	maxReplayEntries           = 16384
)

type replayCache struct {
	mu        sync.Mutex
	entries   map[string]int64
	lastSweep time.Time
	maxSize   int
}

func (c *replayCache) consume(key string, expUnix int64, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]int64)
	}
	nowUnix := now.Unix()
	limit := c.maxSize
	if limit <= 0 {
		limit = maxReplayEntries
	}
	if c.lastSweep.IsZero() || now.Sub(c.lastSweep) >= time.Minute || len(c.entries) >= limit {
		for k, exp := range c.entries {
			if exp < nowUnix {
				delete(c.entries, k)
			}
		}
		c.lastSweep = now
	}
	if exp, seen := c.entries[key]; seen && exp >= nowUnix {
		return false
	}
	if len(c.entries) >= limit {
		var oldestKey string
		var oldestExp int64
		first := true
		for k, exp := range c.entries {
			if first || exp < oldestExp {
				oldestKey, oldestExp, first = k, exp, false
			}
		}
		if !first {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[key] = expUnix
	return true
}

type challengeService struct {
	mu         sync.Mutex
	secret     [32]byte
	ready      bool
	difficulty int
	replays    replayCache
}

func (s *challengeService) setKey(key []byte) {
	if len(key) != 32 {
		return
	}
	s.mu.Lock()
	copy(s.secret[:], key)
	s.ready = true
	s.mu.Unlock()
}

func (s *challengeService) secretKey() [32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready {
		_, _ = rand.Read(s.secret[:])
		s.ready = true
	}
	return s.secret
}

func (s *challengeService) rateDifficulty() int {
	s.mu.Lock()
	diff := s.difficulty
	s.mu.Unlock()
	if diff <= 0 {
		return defaultChallengeDifficulty
	}
	return diff
}

func scopeCookieTag(appScope string) string {
	sum := sha256.Sum256([]byte("neosco-clearance:" + appScope))
	return hex.EncodeToString(sum[:4])
}

func clearanceCookieName(appScope string) string {
	return "__neosco_clearance_" + scopeCookieTag(appScope)
}

func clearanceCookieBaseName(kind, appScope string) string {
	tag := scopeCookieTag(appScope)
	switch kind {
	case challengeKindWAF:
		return "neosco_waf_clear_" + tag
	case challengeKindBot:
		return "neosco_bot_clear_" + tag
	default:
		return "__neosco_clearance_" + tag
	}
}

func clearanceCookieNameFor(kind, appScope string, secure bool) string {
	base := clearanceCookieBaseName(kind, appScope)
	if secure {
		return "__Host-" + base
	}
	return base
}

func (s *challengeService) sign(parts ...string) string {
	secret := s.secretKey()
	mac := hmac.New(sha256.New, secret[:])
	for i, part := range parts {
		if i > 0 {
			mac.Write([]byte{0})
		}
		mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *challengeService) verifyMAC(expectedHex string, parts ...string) bool {
	got, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(s.sign(parts...))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func (s *challengeService) issueToken(kind, appScope string, ip netip.Addr, difficulty int, solveWindow time.Duration, now time.Time) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	seed := hex.EncodeToString(raw[:])
	exp := strconv.FormatInt(now.Add(solveWindow).Unix(), 10)
	diff := strconv.Itoa(difficulty)
	sig := s.sign("pow", kind, appScope, ip.String(), seed, exp, diff)
	return seed + "." + exp + "." + diff + "." + sig
}

func (s *challengeService) verifySolution(kind, appScope string, ip netip.Addr, minDifficulty int, token, solution string, now time.Time) bool {
	if len(token) == 0 || len(token) > 256 || len(solution) == 0 || len(solution) > 64 || !ip.IsValid() {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return false
	}
	seed, expRaw, diffRaw, sig := parts[0], parts[1], parts[2], parts[3]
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
	if !s.verifyMAC(sig, "pow", kind, appScope, ip.String(), seed, expRaw, diffRaw) {
		return false
	}
	sum := sha256.Sum256([]byte(seed + ":" + solution))
	if !hasLeadingZeroBits(sum[:], diff) {
		return false
	}
	return s.replays.consume(kind+":"+seed, exp, now)
}

func hasLeadingZeroBits(digest []byte, bits int) bool {
	fullBytes := bits / 8
	remBits := uint(bits % 8)
	if fullBytes > len(digest) {
		return false
	}
	for i := range fullBytes {
		if digest[i] != 0 {
			return false
		}
	}
	if remBits == 0 {
		return true
	}
	if fullBytes >= len(digest) {
		return false
	}
	mask := byte(0xff << (8 - remBits))
	return digest[fullBytes]&mask == 0
}

func clampClearanceTTL(kind string, ttl time.Duration) time.Duration {
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if kind == challengeKindWAF && ttl > maxWAFChallengeTTL {
		ttl = maxWAFChallengeTTL
	}
	return ttl
}

func (s *challengeService) issueClearanceValue(kind, appScope string, ip netip.Addr, ttl time.Duration, now time.Time) string {
	exp := strconv.FormatInt(now.Add(ttl).Unix(), 10)
	sig := s.sign("clear", kind, appScope, ip.String(), exp)
	return exp + "." + sig
}

func (s *challengeService) issueClearanceCookie(r *http.Request, p *policy, peer, kind, appScope string, ip netip.Addr, ttl time.Duration, now time.Time) *http.Cookie {
	ttl = clampClearanceTTL(kind, ttl)
	secure := isSecureRequest(r, p, peer)
	return &http.Cookie{
		Name:     clearanceCookieNameFor(kind, appScope, secure),
		Value:    s.issueClearanceValue(kind, appScope, ip, ttl, now),
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	}
}

func (s *challengeService) hasValidClearance(r *http.Request, kind, appScope string, ip netip.Addr, maxTTL time.Duration, now time.Time) bool {
	if r == nil || !ip.IsValid() {
		return false
	}
	base := clearanceCookieBaseName(kind, appScope)
	for _, name := range []string{"__Host-" + base, base} {
		c, err := r.Cookie(name)
		if err != nil || c.Value == "" {
			continue
		}
		expStr, sig, ok := strings.Cut(c.Value, ".")
		if !ok {
			continue
		}
		exp, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil || now.Unix() > exp {
			continue
		}
		if maxTTL > 0 && exp > now.Unix()+int64(maxTTL.Seconds()) {
			continue
		}
		if s.verifyMAC(sig, "clear", kind, appScope, ip.String(), expStr) {
			return true
		}
	}
	return false
}

func writeChallengeHeaders(w http.ResponseWriter) string {
	var nonceBytes [16]byte
	_, _ = rand.Read(nonceBytes[:])
	cspNonce := hex.EncodeToString(nonceBytes[:])

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", fmt.Sprintf(
		"default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		cspNonce, cspNonce,
	))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept")
	return cspNonce
}

// isBrowserChallengeEligible returns true only for browser-compatible HTML
// navigation requests (GET/HEAD with explicit text/html preference, never CORS
// preflights, WebSocket upgrades, or JSON/XML/wildcard API clients).
func isBrowserChallengeEligible(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Access-Control-Request-Method") != "" || isProtocolUpgrade(r) {
		return false
	}
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	htmlQ := -1.0
	otherQ := -1.0
	for _, part := range strings.Split(accept, ",") {
		typ, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		q := 1.0
		if raw, ok := params["q"]; ok {
			q, err = strconv.ParseFloat(raw, 64)
			if err != nil || !(q >= 0 && q <= 1) {
				continue
			}
		}
		switch {
		case typ == "text/html" || typ == "application/xhtml+xml":
			if q > htmlQ {
				htmlQ = q
			}
		case typ == "application/json" || strings.HasSuffix(typ, "+json") ||
			typ == "application/xml" || typ == "text/xml" || strings.HasSuffix(typ, "+xml"):
			if q > otherQ {
				otherQ = q
			}
		}
	}
	return htmlQ > 0 && htmlQ >= otherQ
}

func isChallengeSubmission(r *http.Request) bool {
	return r != nil && r.Method == http.MethodPost && r.URL != nil && r.URL.Query().Get(challengeQueryParam) == "1"
}

func safeReturnPath(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n\\") {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	q := u.Query()
	q.Del(challengeQueryParam)
	u.RawQuery = q.Encode()
	out := u.RequestURI()
	if !strings.HasPrefix(out, "/") || strings.HasPrefix(out, "//") {
		return "/"
	}
	return out
}

func challengeSubmitURL(r *http.Request) string {
	base := "/"
	if r != nil && r.URL != nil {
		base = safeReturnPath(r.URL.RequestURI())
	}
	u, err := url.Parse(base)
	if err != nil {
		return "/?" + challengeQueryParam + "=1"
	}
	q := u.Query()
	q.Set(challengeQueryParam, "1")
	u.RawQuery = q.Encode()
	return u.RequestURI()
}

func (s *challengeService) handleRateSubmission(w http.ResponseWriter, r *http.Request, p *policy, peer, appScope string, ip netip.Addr, now time.Time) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return false
	}
	token := values.Get("token")
	solution := values.Get("solution")
	returnTo := safeReturnPath(values.Get("returnTo"))
	if !s.verifySolution(challengeKindRate, appScope, ip, s.rateDifficulty(), token, solution, now) {
		return false
	}
	http.SetCookie(w, s.issueClearanceCookie(r, p, peer, challengeKindRate, appScope, ip, clearanceCookieTTL, now))
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("X-Neosco-Challenge") == "fetch" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
		return true
	}
	w.Header().Set("Location", returnTo)
	w.WriteHeader(http.StatusSeeOther)
	return true
}

func (s *challengeService) writeRateInterstitial(w http.ResponseWriter, r *http.Request, appScope string, ip netip.Addr, now time.Time) {
	diff := s.rateDifficulty()
	token := s.issueToken(challengeKindRate, appScope, ip, diff, challengeTokenTTL, now)
	cspNonce := writeChallengeHeaders(w)

	returnTo := "/"
	if r != nil && r.URL != nil {
		returnTo = safeReturnPath(r.URL.RequestURI())
	}
	actionURL := challengeSubmitURL(r)

	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Checking your browser</title>
<style nonce="%s">
body{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:1rem}
main{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:2rem;max-width:420px;width:100%%;box-shadow:0 4px 20px rgba(15,23,42,.06);text-align:center}
h1{font-size:1.25rem;margin:0 0 .5rem}
p{color:#475569;font-size:.95rem;margin:0 0 1.25rem;line-height:1.5}
.spinner{width:28px;height:28px;border:3px solid #cbd5e1;border-top-color:#0f172a;border-radius:50%%;margin:0 auto 1rem;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
#status{font-size:.85rem;color:#64748b}
</style>
</head>
<body>
<main>
<div class="spinner" aria-hidden="true"></div>
<h1>Verifying your browser</h1>
<p>This quick local security check protects the application from automated traffic. You will be redirected automatically.</p>
<div id="status" role="status">Computing proof of work…</div>
<noscript><p>JavaScript is required to complete this browser verification.</p></noscript>
<form id="pow-form" method="POST" action="%s">
<input type="hidden" name="token" id="pow-token" value="%s">
<input type="hidden" name="solution" id="pow-solution" value="">
<input type="hidden" name="returnTo" value="%s">
</form>
</main>
<script nonce="%s">
(function(){
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function sha256(str){
var bytes=[];
for(var i=0;i<str.length;i++){bytes.push(str.charCodeAt(i)&0xff);}
var bitLen=bytes.length*8;
bytes.push(0x80);
while((bytes.length%%64)!==56){bytes.push(0);}
for(var i=7;i>=0;i--){bytes.push((i<4?Math.floor(bitLen/Math.pow(2,i*8)):0)&0xff);}
var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
var W=new Array(64);
for(var off=0;off<bytes.length;off+=64){
for(var t=0;t<16;t++){W[t]=(bytes[off+t*4]<<24)|(bytes[off+t*4+1]<<16)|(bytes[off+t*4+2]<<8)|bytes[off+t*4+3];}
for(var t=16;t<64;t++){
var s0=((W[t-15]>>>7)|(W[t-15]<<25))^((W[t-15]>>>18)|(W[t-15]<<14))^(W[t-15]>>>3);
var s1=((W[t-2]>>>17)|(W[t-2]<<15))^((W[t-2]>>>19)|(W[t-2]<<13))^(W[t-2]>>>10);
W[t]=(W[t-16]+s0+W[t-7]+s1)|0;
}
var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
for(var t=0;t<64;t++){
var S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
var ch=(e&f)^((~e)&g);
var t1=(h+S1+ch+K[t]+W[t])|0;
var S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
var maj=(a&b)^(a&c)^(b&c);
var t2=(S0+maj)|0;
h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
}
H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
}
return H;
}
function hasZeroBits(H,bits){
var w=0;
while(bits>=32){if(H[w]!==0)return false;bits-=32;w++;}
if(bits===0)return true;
return ((H[w]>>>0)>>>(32-bits))===0;
}
var token=document.getElementById("pow-token").value;
var seed=token.split(".")[0];
var diff=%d;
var status=document.getElementById("status");
var n=0;
function step(){
var end=n+2000;
for(;n<end;n++){
if(hasZeroBits(sha256(seed+":"+n),diff)){
document.getElementById("pow-solution").value=String(n);
status.textContent="Verification complete. Redirecting…";
document.getElementById("pow-form").submit();
return;
}
}
setTimeout(step,0);
}
setTimeout(step,0);
})();
</script>
</body>
</html>`,
		cspNonce,
		html.EscapeString(actionURL),
		html.EscapeString(token),
		html.EscapeString(returnTo),
		cspNonce,
		diff,
	)

	w.WriteHeader(http.StatusTooManyRequests)
	if r == nil || r.Method != http.MethodHead {
		_, _ = io.WriteString(w, page)
	}
}
