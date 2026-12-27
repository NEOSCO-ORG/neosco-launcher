package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

const (
	inspectionLimit     = 128 << 10
	maxSecLangRules     = 64
	maxSecLangLineBytes = 4096

	curatedRuleBaseID    = 990001
	curatedRawRuleBaseID = 990051
	processorRuleBaseID  = 990090
	processorRuleEndID   = 990099
	legacyRuleBaseID     = 990101
	legacyRawRuleBaseID  = 990201
)

var errUnsupportedEncoding = errors.New("unsupported content encoding")

type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

type rule struct {
	id      string
	score   int
	pattern *regexp.Regexp
}

type wafRuleMeta struct {
	id     string
	score  int
	action string
}

type Match struct {
	ID     string `json:"id"`
	Score  int    `json:"score"`
	Action string `json:"action,omitempty"`
}

var curated = []rule{
	{"script-element", 5, regexp.MustCompile(`(?i)<\s*script(?:[\s>/]|$)`)},
	{"sql-union", 5, regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\b`)},
	{"parent-directory", 3, regexp.MustCompile(`(?:^|[/\\])\.\.[/\\]`)},
	{"active-uri", 3, regexp.MustCompile(`(?i)\bjavascript\s*:`)},
}
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

var (
	forbiddenOperatorsRe = regexp.MustCompile(`(?i)(?:^|[\s"!])@(?:inspectfile|pmfromfile|pmf|ipmatchfromfile|geolookup|rbl|fuzzyhash)(?:[\s"']|$)`)
	forbiddenActionsRe   = regexp.MustCompile(`(?i)(?:^|[\s,"'])(?:ctl\s*:\s*(?:ruleengine|auditengine|auditlogparts|debugloglevel)|exec\s*:|setenv\s*:|pause\s*:)`)
	anomalyScoreRe       = regexp.MustCompile(`(?i)setvar\s*:\s*['"]?tx\.[a-z0-9_]*anomaly_score[a-z0-9_]*\s*=\s*\+(\d+)`)
	disruptiveActionRe   = regexp.MustCompile(`(?i)(?:^|[\s,"'])(?:deny|drop)(?:[\s,"':]|$)`)
	noLogActionRe        = regexp.MustCompile(`(?i)(?:^|[\s,"'])nolog(?:[\s,"']|$)`)
	weakenDirectiveRe    = regexp.MustCompile(`(?i)(?:^\s*secruleremovebyid\b|ctl\s*:\s*ruleremove(?:target)?byid\b)`)
)

func secLangError(msg string) error {
	return fmt.Errorf("%w: %s", ErrPolicy, msg)
}

func secLangWeakens(directive string) bool {
	return weakenDirectiveRe.MatchString(directive)
}

func normalizeSecLangDirectives(entries []string) ([]string, error) {
	if len(entries) > maxSecLangRules {
		return nil, secLangError(fmt.Sprintf("at most %d SecLang directives are allowed", maxSecLangRules))
	}
	var out []string
	for _, entry := range entries {
		if len(entry) > maxSecLangLineBytes {
			return nil, secLangError("SecLang directive exceeds 4096 bytes")
		}
		logical, err := splitSecLangLogicalLines(entry)
		if err != nil {
			return nil, err
		}
		if len(logical) == 0 {
			return nil, secLangError("empty SecLang directive")
		}
		for _, line := range logical {
			if err := validateSecLangDirective(line); err != nil {
				return nil, err
			}
			out = append(out, line)
			if len(out) > maxSecLangRules {
				return nil, secLangError(fmt.Sprintf("at most %d SecLang directives are allowed", maxSecLangRules))
			}
		}
	}
	return out, nil
}

func splitSecLangLogicalLines(raw string) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []string
	var buf strings.Builder
	continuing := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !continuing {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
		}
		if strings.HasSuffix(trimmed, "\\") {
			part := strings.TrimSpace(strings.TrimSuffix(trimmed, "\\"))
			if buf.Len() > 0 && part != "" {
				buf.WriteByte(' ')
			}
			buf.WriteString(part)
			continuing = true
			continue
		}
		if buf.Len() > 0 && trimmed != "" {
			buf.WriteByte(' ')
		}
		buf.WriteString(trimmed)
		continuing = false
		if buf.Len() > 0 {
			out = append(out, buf.String())
			buf.Reset()
		}
	}
	if continuing {
		return nil, secLangError("unterminated line continuation in SecLang directive")
	}
	return out, nil
}

func validateSecLangDirective(line string) error {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return secLangError("empty SecLang directive")
	}
	name := strings.ToLower(fields[0])
	switch name {
	case "secrule", "secruleremovebyid", "secruleupdatetargetbyid":
	default:
		return secLangError(fmt.Sprintf("SecLang directive %q is not allowed", fields[0]))
	}
	if forbiddenOperatorsRe.MatchString(line) {
		return secLangError("SecLang file or external lookup operators are not allowed")
	}
	if forbiddenActionsRe.MatchString(line) {
		return secLangError("SecLang engine override or external execution actions are not allowed")
	}
	return nil
}

func escapeSecLangQuoted(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}

func (p *policy) compileWAF() error {
	if !slices.Contains([]string{"off", "detect", "block"}, p.WAF) || p.Threshold < 1 || p.Threshold > 100 || len(p.Rules) > 16 {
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
		if len(parts) != 3 || !idPattern.MatchString(parts[0]) || len(parts[2]) > 256 || strings.ContainsAny(parts[2], "\r\n") {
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
	secLangLines, err := normalizeSecLangDirectives(p.SecLangRules)
	if err != nil {
		return err
	}

	engineMode := "DetectionOnly"
	switch p.WAF {
	case "off":
		engineMode = "Off"
	case "block":
		engineMode = "On"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "SecRuleEngine %s\n", engineMode)
	fmt.Fprintf(&b, "SecRequestBodyAccess On\n")
	fmt.Fprintf(&b, "SecRequestBodyLimit %d\n", inspectionLimit)
	fmt.Fprintf(&b, "SecRequestBodyNoFilesLimit %d\n", inspectionLimit)
	fmt.Fprintf(&b, "SecRequestBodyInMemoryLimit %d\n", inspectionLimit)
	fmt.Fprintf(&b, "SecRequestBodyLimitAction ProcessPartial\n")
	fmt.Fprintf(&b, "SecAuditEngine Off\n")

	// Body processor selection for text, JSON, XML while disabling multipart inspection.
	fmt.Fprintf(&b, `SecRule REQUEST_HEADERS:Content-Type "^(?i)text/" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=RAW"`+"\n", processorRuleBaseID)
	fmt.Fprintf(&b, `SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/json|application/[^;\s]+\+json)(?:\s*;|$)" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"`+"\n", processorRuleBaseID+1)
	fmt.Fprintf(&b, `SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/xml|text/xml|application/[^;\s]+\+xml)(?:\s*;|$)" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=XML"`+"\n", processorRuleBaseID+2)
	fmt.Fprintf(&b, `SecRule REQUEST_HEADERS:Content-Type "^(?i)multipart/" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyAccess=Off"`+"\n", processorRuleBaseID+3)

	p.ruleMeta = make(map[int]wafRuleMeta, len(p.rules)*2)
	for i, r := range p.rules {
		var numID, rawNumID int
		if i < len(curated) {
			numID = curatedRuleBaseID + i
			rawNumID = curatedRawRuleBaseID + i
		} else {
			numID = legacyRuleBaseID + (i - len(curated))
			rawNumID = legacyRawRuleBaseID + (i - len(curated))
		}
		meta := wafRuleMeta{id: r.id, score: r.score, action: "pass"}
		p.ruleMeta[numID] = meta
		p.ruleMeta[rawNumID] = meta
		pattern := escapeSecLangQuoted(r.pattern.String())
		fmt.Fprintf(&b, `SecRule REQUEST_FILENAME|QUERY_STRING|REQUEST_BODY|ARGS_POST|TX:json_request_body|XML:/* "@rx %s" "id:%d,phase:2,pass,log,t:none,t:urlDecodeUni"`+"\n",
			pattern, numID)
		fmt.Fprintf(&b, `SecRule REQUEST_FILENAME|QUERY_STRING|REQUEST_BODY|ARGS_POST|TX:json_request_body|XML:/* "@rx %s" "id:%d,phase:2,pass,log,t:none"`+"\n",
			pattern, rawNumID)
	}
	for _, line := range secLangLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}

	waf, err := coraza.NewWAF(
		coraza.NewWAFConfig().
			WithRootFS(emptyFS{}).
			WithDirectives(b.String()),
	)
	if err != nil {
		return secLangError(fmt.Sprintf("SecLang compile error: %v", err))
	}
	p.waf = waf
	return nil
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

func isInspectableMediaType(contentType string) bool {
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return strings.HasPrefix(media, "text/") ||
		media == "application/json" ||
		strings.HasSuffix(media, "+json") ||
		media == "application/xml" ||
		strings.HasSuffix(media, "+xml") ||
		media == "application/x-www-form-urlencoded"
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

func bodyPrefixBytes(r *http.Request) ([]byte, bool, error) {
	if r.Body == nil || r.Body == http.NoBody || isProtocolUpgrade(r) {
		return nil, false, nil
	}
	if !isInspectableMediaType(r.Header.Get("Content-Type")) {
		return nil, false, nil
	}
	encodings := contentEncodings(r.Header)
	if len(encodings) > 0 {
		if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
			return nil, false, nil
		}
		if len(encodings) > 1 || (encodings[0] != "gzip" && encodings[0] != "x-gzip" && encodings[0] != "deflate") {
			return nil, false, errUnsupportedEncoding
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
			return nil, false, nil
		}
		inspected, err = decompressPrefix(encodings[0], raw)
		if err != nil {
			return nil, false, err
		}
	}
	return inspected, len(inspected) > 0, nil
}

func splitSampleTarget(path, query string) (string, string) {
	cleanQuery := strings.TrimPrefix(strings.TrimSpace(query), "?")
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		pathQuery := path[idx+1:]
		path = path[:idx]
		if cleanQuery == "" {
			cleanQuery = pathQuery
		} else if pathQuery != "" {
			cleanQuery = pathQuery + "&" + cleanQuery
		}
	}
	return path, cleanQuery
}

func (p *policy) inspectRequest(method, path string, r *http.Request) ([]Match, int, bool, error) {
	if p.WAF == "off" || slices.Contains(p.Exclude, path) {
		return nil, 0, false, nil
	}
	if isProtocolUpgrade(r) {
		return nil, 0, false, nil
	}
	body, hasBody, bodyErr := bodyPrefixBytes(r)
	headers := r.Header.Clone()
	if r.Host != "" && headers.Get("Host") == "" {
		headers.Set("Host", r.Host)
	}
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	query := ""
	if r.URL != nil {
		query = r.URL.RawQuery
	}
	matches, score, interrupted := p.inspectParts(method, path, query, proto, headers, body, hasBody)
	return matches, score, interrupted, bodyErr
}

func (p *policy) inspectSample(method, path string, s *Sample) ([]Match, int, bool) {
	if p.WAF == "off" || slices.Contains(p.Exclude, path) {
		return nil, 0, false
	}
	samplePath, query := splitSampleTarget(s.Path, s.Query)
	if path != "" {
		samplePath = path
	}
	headers := http.Header{}
	for k, v := range s.Headers {
		if strings.TrimSpace(k) != "" {
			headers.Add(k, v)
		}
	}
	if s.Cookies != "" {
		if existing := headers.Get("Cookie"); existing != "" {
			headers.Set("Cookie", existing+"; "+s.Cookies)
		} else {
			headers.Set("Cookie", s.Cookies)
		}
	}
	var body []byte
	hasBody := false
	if s.Body != "" {
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "text/plain")
		}
		if isInspectableMediaType(headers.Get("Content-Type")) {
			raw := []byte(s.Body)
			if len(raw) > inspectionLimit {
				raw = raw[:inspectionLimit]
			}
			body = raw
			hasBody = true
		}
	}
	if method == "" {
		method = "GET"
	}
	return p.inspectParts(method, samplePath, query, "HTTP/1.1", headers, body, hasBody)
}

func (p *policy) inspect(path, query, body string) ([]Match, int) {
	headers := http.Header{}
	var bodyBytes []byte
	hasBody := false
	if body != "" {
		headers.Set("Content-Type", "text/plain")
		bodyBytes = []byte(body)
		if len(bodyBytes) > inspectionLimit {
			bodyBytes = bodyBytes[:inspectionLimit]
		}
		hasBody = true
	}
	matches, score, _ := p.inspectParts("GET", path, query, "HTTP/1.1", headers, bodyBytes, hasBody)
	return matches, score
}

func (p *policy) inspectParts(method, path, query, proto string, headers http.Header, body []byte, hasBody bool) ([]Match, int, bool) {
	if p.WAF == "off" || p.waf == nil || slices.Contains(p.Exclude, path) {
		return nil, 0, false
	}
	tx := p.waf.NewTransaction()
	defer tx.Close()

	uri := path
	if query != "" {
		uri += "?" + query
	}
	tx.ProcessURI(uri, method, proto)
	for name, values := range headers {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	it := tx.ProcessRequestHeaders()
	if it == nil {
		if hasBody && len(body) > 0 {
			it, _, _ = tx.WriteRequestBody(body)
		}
		if it == nil {
			it, _ = tx.ProcessRequestBody()
		}
	}

	seen := map[int]bool{}
	seenMeta := map[string]bool{}
	var matches []Match
	score := 0
	for _, mr := range tx.MatchedRules() {
		ruleID := mr.Rule().ID()
		if ruleID >= processorRuleBaseID && ruleID <= processorRuleEndID {
			continue
		}
		if seen[ruleID] {
			continue
		}
		seen[ruleID] = true

		if meta, ok := p.ruleMeta[ruleID]; ok {
			if seenMeta[meta.id] {
				continue
			}
			seenMeta[meta.id] = true
			matches = append(matches, Match{ID: meta.id, Score: meta.score, Action: meta.action})
			score += meta.score
			continue
		}

		raw := mr.Rule().Raw()
		isDeny := disruptiveActionRe.MatchString(raw)
		extractedScore := extractAnomalyScore(raw)
		if !isDeny && noLogActionRe.MatchString(raw) && extractedScore == 0 {
			continue
		}
		action := "pass"
		ruleScore := extractedScore
		if isDeny {
			action = "deny"
			if ruleScore < p.Threshold {
				ruleScore = p.Threshold
			}
		} else if !noLogActionRe.MatchString(raw) {
			action = "log"
		}
		matches = append(matches, Match{
			ID:     strconv.Itoa(ruleID),
			Score:  ruleScore,
			Action: action,
		})
		score += ruleScore
	}

	interrupted := it != nil && p.WAF == "block"
	return matches, score, interrupted
}

func extractAnomalyScore(raw string) int {
	total := 0
	for _, m := range anomalyScoreRe.FindAllStringSubmatch(raw, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			total += n
		}
	}
	return total
}
