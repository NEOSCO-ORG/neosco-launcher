package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const inspectionLimit = 128 << 10

var errUnsupportedEncoding = errors.New("unsupported content encoding")

type rule struct {
	id      string
	score   int
	pattern *regexp.Regexp
}
type Match struct {
	ID    string `json:"id"`
	Score int    `json:"score"`
}

type WAFException struct {
	ID      string   `json:"id,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
	RuleIDs []string `json:"ruleIds,omitempty"`
	Params  []string `json:"params,omitempty"`
	Headers []string `json:"headers,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

type wafException struct {
	label   string
	paths   []pathMatcher
	methods []string
	ruleIDs []string
	params  map[string]bool
	headers map[string]bool
	sources []netip.Prefix
}

type inspectRequest struct {
	method      string
	ip          netip.Addr
	path        string
	query       string
	headers     http.Header
	body        string
	contentType string
}

type inspectResult struct {
	matches        []Match
	score          int
	blockScore     int
	challengeScore int
	exceptions     []string
}

var curated = []rule{
	{"script-element", 5, regexp.MustCompile(`(?i)<\s*script(?:[\s>/]|$)`)},
	{"sql-union", 5, regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\b`)},
	{"parent-directory", 3, regexp.MustCompile(`(?:^|[/\\])\.\.[/\\]`)},
	{"active-uri", 3, regexp.MustCompile(`(?i)\bjavascript\s*:`)},
}
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func wafRank(mode string) int {
	switch mode {
	case "off":
		return 0
	case "detect":
		return 1
	case "challenge":
		return 2
	case "block":
		return 3
	default:
		return -1
	}
}

func wafExceptionsEqual(a, b []WAFException) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID ||
			!slices.Equal(a[i].Paths, b[i].Paths) ||
			!slices.Equal(a[i].Methods, b[i].Methods) ||
			!slices.Equal(a[i].RuleIDs, b[i].RuleIDs) ||
			!slices.Equal(a[i].Params, b[i].Params) ||
			!slices.Equal(a[i].Headers, b[i].Headers) ||
			!slices.Equal(a[i].Sources, b[i].Sources) {
			return false
		}
	}
	return true
}

func weakerRuleOverrides(old, next Settings) bool {
	ids := map[string]bool{}
	for id := range old.RuleOverrides {
		ids[id] = true
	}
	for id := range next.RuleOverrides {
		ids[id] = true
	}
	for id := range ids {
		oldMode := old.WAF
		if m, ok := old.RuleOverrides[id]; ok {
			oldMode = m
		}
		nextMode := next.WAF
		if m, ok := next.RuleOverrides[id]; ok {
			nextMode = m
		}
		if wafRank(nextMode) < wafRank(oldMode) {
			return true
		}
	}
	return false
}

func compileExceptionPaths(entries []string) ([]pathMatcher, error) {
	var result []pathMatcher
	for _, entry := range entries {
		if entry == "" || len(entry) > 256 {
			return nil, ErrPolicy
		}
		if strings.HasPrefix(entry, "/") {
			if strings.ContainsAny(entry, "?#\\") {
				return nil, ErrPolicy
			}
			exact := entry
			result = append(result, pathMatcher{test: func(v string) bool { return v == exact }})
			continue
		}
		if exact, ok := strings.CutPrefix(entry, "exact:"); ok {
			if !strings.HasPrefix(exact, "/") || strings.ContainsAny(exact, "?#\\") {
				return nil, ErrPolicy
			}
			result = append(result, pathMatcher{test: func(v string) bool { return v == exact }})
			continue
		}
		compiled, err := compilePaths([]string{entry})
		if err != nil {
			return nil, err
		}
		result = append(result, compiled...)
	}
	return result, nil
}

func (p *policy) compileWAF() error {
	if wafRank(p.WAF) < 0 || p.Threshold < 1 || p.Threshold > 100 || len(p.Rules) > 16 {
		return ErrPolicy
	}
	if p.ChallengeTTL < 1 || p.ChallengeTTL > 1440 || p.ChallengeDifficulty < 1 || p.ChallengeDifficulty > 24 || (p.ChallengeFallback != "detect" && p.ChallengeFallback != "block") {
		return ErrPolicy
	}
	if len(p.RuleOverrides) > 32 || len(p.WAFExceptions) > 64 {
		return ErrPolicy
	}
	for _, v := range p.Exclude {
		if !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "?#\\") {
			return ErrPolicy
		}
	}
	p.rules = slices.Clone(curated)
	for _, raw := range p.Rules {
		parts := strings.SplitN(raw, ":", 3)
		if len(parts) != 3 || !idPattern.MatchString(parts[0]) || len(parts[2]) > 256 {
			return ErrPolicy
		}
		score, err := strconv.Atoi(parts[1])
		if err != nil || score < 1 || score > 100 {
			return ErrPolicy
		}
		re, err := regexp.Compile(parts[2])
		if err != nil || re.MatchString("") {
			return ErrPolicy
		}
		for _, r := range p.rules {
			if r.id == parts[0] {
				return ErrPolicy
			}
		}
		p.rules = append(p.rules, rule{parts[0], score, re})
	}
	for id, mode := range p.RuleOverrides {
		if !idPattern.MatchString(id) || wafRank(mode) < 0 {
			return ErrPolicy
		}
	}
	p.exceptions = nil
	for i, ex := range p.WAFExceptions {
		if ex.ID != "" && !idPattern.MatchString(ex.ID) {
			return ErrPolicy
		}
		if len(ex.Paths)+len(ex.Methods)+len(ex.RuleIDs)+len(ex.Params)+len(ex.Headers)+len(ex.Sources) == 0 {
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
		for _, id := range ex.RuleIDs {
			if !idPattern.MatchString(id) {
				return ErrPolicy
			}
		}
		params := map[string]bool{}
		for _, name := range ex.Params {
			if name == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
				return ErrPolicy
			}
			params[name] = true
		}
		headers := map[string]bool{}
		for _, name := range ex.Headers {
			if name == "" || len(name) > 128 || !headerNamePattern.MatchString(name) {
				return ErrPolicy
			}
			headers[http.CanonicalHeaderKey(name)] = true
		}
		sources, err := prefixes(ex.Sources)
		if err != nil {
			return ErrPolicy
		}
		label := ex.ID
		if label == "" {
			label = "exception-" + strconv.Itoa(i+1)
		}
		p.exceptions = append(p.exceptions, wafException{
			label:   label,
			paths:   compiledPaths,
			methods: ex.Methods,
			ruleIDs: ex.RuleIDs,
			params:  params,
			headers: headers,
			sources: sources,
		})
	}
	return nil
}

func (p *policy) ruleMode(id string) string {
	if mode, ok := p.RuleOverrides[id]; ok {
		return mode
	}
	return p.WAF
}

func (p *policy) hasActiveWAF() bool {
	if p.WAF != "off" {
		return true
	}
	for _, mode := range p.RuleOverrides {
		if mode != "off" {
			return true
		}
	}
	return false
}

// Replay the consumed prefix, any read failure and the untouched remainder.
// The caller retains ownership of the original body.
type replay struct {
	io.Reader
	io.Closer
}
type readFailure struct{ err error }

func (f readFailure) Read([]byte) (int, error) { return 0, f.err }

func headerHasToken(values []string, target string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), target) {
				return true
			}
		}
	}
	return false
}

func isProtocolUpgrade(r *http.Request) bool {
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	if !headerHasToken(r.Header.Values("Connection"), "upgrade") {
		return false
	}
	for _, value := range r.Header.Values("Upgrade") {
		for _, part := range strings.Split(value, ",") {
			if strings.TrimSpace(part) != "" {
				return true
			}
		}
	}
	return false
}

func contentEncodings(h http.Header) []string {
	var encodings []string
	for _, value := range h.Values("Content-Encoding") {
		for _, part := range strings.Split(value, ",") {
			token := strings.ToLower(strings.TrimSpace(part))
			if token == "" || token == "identity" {
				continue
			}
			encodings = append(encodings, token)
		}
	}
	return encodings
}

func decompressPrefix(encoding string, raw []byte) ([]byte, error) {
	var (
		zr  io.ReadCloser
		err error
	)
	switch encoding {
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case "deflate":
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		return nil, errUnsupportedEncoding
	}
	if err != nil {
		return nil, errUnsupportedEncoding
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, inspectionLimit))
	if err != nil {
		if len(raw) == inspectionLimit && len(out) > 0 && errors.Is(err, io.ErrUnexpectedEOF) {
			return out, nil
		}
		return nil, errUnsupportedEncoding
	}
	return out, nil
}

func hexDigit(b byte) (byte, bool) {
	switch {
	case '0' <= b && b <= '9':
		return b - '0', true
	case 'a' <= b && b <= 'f':
		return b - 'a' + 10, true
	case 'A' <= b && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func tolerantQueryUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(s) {
				hi, okHi := hexDigit(s[i+1])
				lo, okLo := hexDigit(s[i+2])
				if okHi && okLo {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func bodyPrefix(r *http.Request) (string, error) {
	if r.Body == nil || r.Body == http.NoBody || isProtocolUpgrade(r) {
		return "", nil
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !(strings.HasPrefix(media, "text/") || media == "application/json" || strings.HasSuffix(media, "+json") || media == "application/x-www-form-urlencoded") {
		return "", nil
	}
	encodings := contentEncodings(r.Header)
	if len(encodings) > 0 {
		if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
			return "", nil
		}
		if len(encodings) > 1 || (encodings[0] != "gzip" && encodings[0] != "x-gzip" && encodings[0] != "deflate") {
			return "", errUnsupportedEncoding
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, inspectionLimit))
	original := r.Body
	var reader io.Reader = original
	if err != nil {
		reader = readFailure{err}
	}
	r.Body = replay{io.MultiReader(bytes.NewReader(raw), reader), original}
	inspected := raw
	if len(encodings) == 1 {
		if len(raw) == 0 {
			return "", nil
		}
		inspected, err = decompressPrefix(encodings[0], raw)
		if err != nil {
			return "", err
		}
	}
	return string(inspected), nil
}

func (ex *wafException) matchesRequestAndRule(req inspectRequest, ruleID string) bool {
	if len(ex.methods) > 0 && !slices.Contains(ex.methods, req.method) {
		return false
	}
	if len(ex.paths) > 0 && !matches(ex.paths, req.method, req.path) {
		return false
	}
	if len(ex.sources) > 0 && (!req.ip.IsValid() || !contains(ex.sources, req.ip)) {
		return false
	}
	if len(ex.ruleIDs) > 0 && !slices.Contains(ex.ruleIDs, ruleID) {
		return false
	}
	return true
}

func appendUnique(list []string, item string) []string {
	if !slices.Contains(list, item) {
		return append(list, item)
	}
	return list
}

func inspectQueryPairs(re *regexp.Regexp, rawQuery string, skipParams map[string]string, applied *[]string) bool {
	if rawQuery == "" {
		return false
	}
	if len(skipParams) == 0 {
		if re.MatchString(rawQuery) {
			return true
		}
		if decoded := tolerantQueryUnescape(rawQuery); decoded != rawQuery && re.MatchString(decoded) {
			return true
		}
		return false
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		rawKey, rawVal, hasEq := strings.Cut(pair, "=")
		key := tolerantQueryUnescape(rawKey)
		if label, ok := skipParams[key]; ok {
			*applied = appendUnique(*applied, label)
			continue
		}
		if re.MatchString(rawKey) || (key != rawKey && re.MatchString(key)) {
			return true
		}
		if hasEq {
			val := tolerantQueryUnescape(rawVal)
			if re.MatchString(rawVal) || (val != rawVal && re.MatchString(val)) {
				return true
			}
		}
	}
	return false
}

func inspectBody(re *regexp.Regexp, body, contentType string, skipParams map[string]string, applied *[]string) bool {
	if body == "" {
		return false
	}
	media, _, _ := mime.ParseMediaType(contentType)
	if len(skipParams) == 0 {
		if media == "application/x-www-form-urlencoded" {
			if re.MatchString(body) {
				return true
			}
			if decoded := tolerantQueryUnescape(body); decoded != body && re.MatchString(decoded) {
				return true
			}
			return false
		}
		return re.MatchString(body)
	}
	if media == "application/x-www-form-urlencoded" {
		return inspectQueryPairs(re, body, skipParams, applied)
	}
	if media == "application/json" || strings.HasSuffix(media, "+json") {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &obj) == nil && obj != nil {
			for k, rawVal := range obj {
				if label, ok := skipParams[k]; ok {
					*applied = appendUnique(*applied, label)
					continue
				}
				if re.MatchString(k) || re.MatchString(string(rawVal)) {
					return true
				}
				var str string
				if json.Unmarshal(rawVal, &str) == nil && re.MatchString(str) {
					return true
				}
			}
			return false
		}
	}
	return re.MatchString(body)
}

func inspectHeaders(re *regexp.Regexp, headers http.Header, skipHeaders map[string]string, applied *[]string) bool {
	for name, vals := range headers {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Cookie" || canonical == "Authorization" {
			continue
		}
		if label, ok := skipHeaders[canonical]; ok {
			*applied = appendUnique(*applied, label)
			continue
		}
		for _, v := range vals {
			if re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

func (p *policy) inspectRequest(req inspectRequest) inspectResult {
	var res inspectResult
	if !p.hasActiveWAF() || slices.Contains(p.Exclude, req.path) {
		return res
	}
	for _, r := range p.rules {
		mode := p.ruleMode(r.id)
		if mode == "off" {
			continue
		}
		skipRule := false
		var skipParams map[string]string
		var skipHeaders map[string]string
		for i := range p.exceptions {
			ex := &p.exceptions[i]
			if !ex.matchesRequestAndRule(req, r.id) {
				continue
			}
			if len(ex.params) == 0 && len(ex.headers) == 0 {
				res.exceptions = appendUnique(res.exceptions, ex.label)
				skipRule = true
				break
			}
			for param := range ex.params {
				if skipParams == nil {
					skipParams = map[string]string{}
				}
				if _, exists := skipParams[param]; !exists {
					skipParams[param] = ex.label
				}
			}
			for hdr := range ex.headers {
				if skipHeaders == nil {
					skipHeaders = map[string]string{}
				}
				if _, exists := skipHeaders[hdr]; !exists {
					skipHeaders[hdr] = ex.label
				}
			}
		}
		if skipRule {
			continue
		}
		matched := r.pattern.MatchString(req.path) ||
			inspectQueryPairs(r.pattern, req.query, skipParams, &res.exceptions) ||
			inspectBody(r.pattern, req.body, req.contentType, skipParams, &res.exceptions) ||
			inspectHeaders(r.pattern, req.headers, skipHeaders, &res.exceptions)
		if matched {
			res.matches = append(res.matches, Match{r.id, r.score})
			res.score += r.score
			if mode == "block" {
				res.blockScore += r.score
				res.challengeScore += r.score
			} else if mode == "challenge" {
				res.challengeScore += r.score
			}
		}
	}
	return res
}

func (p *policy) inspect(path, query, body string) ([]Match, int) {
	res := p.inspectRequest(inspectRequest{path: path, query: query, body: body})
	return res.matches, res.score
}
