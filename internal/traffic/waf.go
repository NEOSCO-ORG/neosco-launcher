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
	minBodyInspectBytes     = 1 << 10
	defaultBodyInspectBytes = 128 << 10
	maxBodyInspectBytes     = 1 << 20
	inspectionLimit         = defaultBodyInspectBytes
	headerInspectionLimit   = 32 << 10
	maxCustomWAFRules       = 64
	maxDisabledWAFRules     = 256
	maxDecodePasses         = 3
	maxSecLangRules         = 64
	maxSecLangLineBytes     = 4096

	processorRuleBaseID = 990090
	processorRuleEndID  = 990099
)

var (
	errUnsupportedEncoding = errors.New("unsupported content encoding")
	errBodyLimit           = errors.New("request body limit exceeded")
)

func bodyOverflowRank(mode string) int {
	switch mode {
	case "allow":
		return 0
	case "detect":
		return 1
	case "block":
		return 2
	default:
		return 1
	}
}

func (p *policy) bodyInspectLimit() int {
	if p.BodyInspectBytes >= minBodyInspectBytes && p.BodyInspectBytes <= maxBodyInspectBytes {
		return p.BodyInspectBytes
	}
	return defaultBodyInspectBytes
}

type emptyFS struct{}

func (emptyFS) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }

type targetMask uint8

const (
	targetPath targetMask = 1 << iota
	targetQuery
	targetBody
	targetHeaders
	targetCookies
	targetAll = targetPath | targetQuery | targetBody | targetHeaders | targetCookies
)

func parseTargetMask(targets []string) (targetMask, bool) {
	var mask targetMask
	for _, t := range targets {
		switch t {
		case "path":
			mask |= targetPath
		case "query":
			mask |= targetQuery
		case "body":
			mask |= targetBody
		case "headers":
			mask |= targetHeaders
		case "cookies":
			mask |= targetCookies
		default:
			return 0, false
		}
	}
	return mask, mask != 0
}

type rule struct {
	id          string
	category    string
	description string
	paranoia    int
	score       int
	targets     targetMask
	pattern     *regexp.Regexp
}

type Match struct {
	ID     string `json:"id"`
	Score  int    `json:"score"`
	Target string `json:"target,omitempty"`
	Action string `json:"action,omitempty"`
}

type CuratedRule struct {
	ID          string `json:"id"`
	Score       int    `json:"score"`
	Description string `json:"description"`
	Pattern     string `json:"pattern"`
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

func curatedRuleMetadata(b *wafBundle) []CuratedRule {
	if b == nil {
		b = embeddedWAFBundle()
	}
	out := make([]CuratedRule, len(b.rules))
	for i, r := range b.rules {
		out[i] = CuratedRule{
			ID:          r.id,
			Score:       r.score,
			Description: r.description,
			Pattern:     r.pattern.String(),
		}
	}
	return out
}

func isCuratedRuleID(b *wafBundle, id string) bool {
	if b == nil {
		b = embeddedWAFBundle()
	}
	for _, r := range b.rules {
		if r.id == id {
			return true
		}
	}
	return false
}

func validExcludePath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "?#\\")
}

func (p *policy) compileWAF(b *wafBundle) error {
	if b == nil {
		b = embeddedWAFBundle()
	}
	if !slices.Contains([]string{"off", "detect", "block"}, p.WAF) || !slices.Contains([]string{"allow", "detect", "block"}, p.BodyOverflow) || p.BodyInspectBytes < minBodyInspectBytes || p.BodyInspectBytes > maxBodyInspectBytes || p.Threshold < 1 || p.Threshold > 100 || p.WAFParanoia < 1 || p.WAFParanoia > 4 || len(p.Rules) > maxCustomWAFRules || len(p.WAFCategories) > maxWAFBundleCategories || len(p.WAFDisabledRules) > maxDisabledWAFRules {
		return ErrPolicy
	}
	disabled := map[string]struct{}{}
	for _, id := range p.DisabledRules {
		if !isCuratedRuleID(b, id) {
			return ErrPolicy
		}
		if _, dup := disabled[id]; dup {
			return ErrPolicy
		}
		disabled[id] = struct{}{}
	}
	for _, id := range p.WAFDisabledRules {
		if !idPattern.MatchString(id) {
			return ErrPolicy
		}
		disabled[id] = struct{}{}
	}
	enabledCategories := make(map[string]bool, len(p.WAFCategories))
	for _, cat := range p.WAFCategories {
		if !idPattern.MatchString(cat) {
			return ErrPolicy
		}
		enabledCategories[cat] = true
	}
	p.pathExcludes = nil
	p.ruleExcludes = nil
	for _, v := range p.Exclude {
		if strings.HasPrefix(v, "/") {
			if !validExcludePath(v) {
				return ErrPolicy
			}
			if p.pathExcludes == nil {
				p.pathExcludes = map[string]struct{}{}
			}
			p.pathExcludes[v] = struct{}{}
			continue
		}
		ruleID, path, ok := strings.Cut(v, ":")
		if !ok || !idPattern.MatchString(ruleID) || !validExcludePath(path) {
			return ErrPolicy
		}
		if p.ruleExcludes == nil {
			p.ruleExcludes = map[string]map[string]struct{}{}
		}
		if p.ruleExcludes[path] == nil {
			p.ruleExcludes[path] = map[string]struct{}{}
		}
		p.ruleExcludes[path][ruleID] = struct{}{}
	}
	p.rules = make([]rule, 0, len(b.rules)+len(p.Rules))
	for _, r := range b.rules {
		if r.paranoia > p.WAFParanoia || !enabledCategories[r.category] {
			continue
		}
		if _, off := disabled[r.id]; off {
			continue
		}
		p.rules = append(p.rules, r)
	}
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
		if isCuratedRuleID(b, parts[0]) {
			return ErrPolicy
		}
		for _, r := range p.rules {
			if r.id == parts[0] {
				return ErrPolicy
			}
		}
		p.rules = append(p.rules, rule{
			id:       parts[0],
			category: "custom",
			paranoia: 1,
			score:    score,
			targets:  targetAll,
			pattern:  re,
		})
	}
	secLangLines, err := normalizeSecLangDirectives(p.SecLangRules)
	if err != nil {
		return err
	}
	p.waf = nil
	if len(secLangLines) == 0 {
		return nil
	}
	engineMode := "DetectionOnly"
	switch p.WAF {
	case "off":
		engineMode = "Off"
	case "block":
		engineMode = "On"
	}
	limit := p.bodyInspectLimit()
	var sb strings.Builder
	fmt.Fprintf(&sb, "SecRuleEngine %s\n", engineMode)
	fmt.Fprintf(&sb, "SecRequestBodyAccess On\n")
	fmt.Fprintf(&sb, "SecRequestBodyLimit %d\n", limit)
	fmt.Fprintf(&sb, "SecRequestBodyNoFilesLimit %d\n", limit)
	fmt.Fprintf(&sb, "SecRequestBodyInMemoryLimit %d\n", limit)
	fmt.Fprintf(&sb, "SecRequestBodyLimitAction ProcessPartial\n")
	fmt.Fprintf(&sb, "SecAuditEngine Off\n")
	fmt.Fprintf(&sb, `SecRule REQUEST_HEADERS:Content-Type "^(?i)text/" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=RAW"`+"\n", processorRuleBaseID)
	fmt.Fprintf(&sb, `SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/json|application/[^;\s]+\+json)(?:\s*;|$)" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"`+"\n", processorRuleBaseID+1)
	fmt.Fprintf(&sb, `SecRule REQUEST_HEADERS:Content-Type "^(?i)(?:application/xml|text/xml|application/[^;\s]+\+xml)(?:\s*;|$)" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=XML"`+"\n", processorRuleBaseID+2)
	fmt.Fprintf(&sb, `SecRule REQUEST_HEADERS:Content-Type "^(?i)multipart/" "id:%d,phase:1,pass,nolog,t:none,ctl:requestBodyAccess=Off"`+"\n", processorRuleBaseID+3)
	for _, line := range secLangLines {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	waf, err := coraza.NewWAF(
		coraza.NewWAFConfig().
			WithRootFS(emptyFS{}).
			WithDirectives(sb.String()),
	)
	if err != nil {
		return secLangError(fmt.Sprintf("SecLang compile error: %v", err))
	}
	p.waf = waf
	return nil
}

func (p *policy) isPathExcluded(path string) bool {
	if len(p.pathExcludes) == 0 {
		return false
	}
	_, ok := p.pathExcludes[path]
	return ok
}

func (p *policy) isRuleExcluded(ruleID, path string) bool {
	if len(p.ruleExcludes) == 0 {
		return false
	}
	rules := p.ruleExcludes[path]
	if len(rules) == 0 {
		return false
	}
	_, ok := rules[ruleID]
	return ok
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
		media == "application/graphql" ||
		media == "application/x-www-form-urlencoded"
}

func classifyContentType(contentType string) (inspect bool, signal string) {
	if strings.TrimSpace(contentType) == "" {
		return true, "missing-content-type"
	}
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return true, "malformed-content-type"
	}
	if isInspectableMediaType(media) {
		return true, ""
	}
	return false, ""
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

func decompressPrefix(encoding string, raw []byte, rawTruncated bool, limit int) ([]byte, bool, error) {
	if limit <= 0 {
		limit = defaultBodyInspectBytes
	}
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
		return nil, false, errUnsupportedEncoding
	}
	if err != nil {
		return nil, false, errUnsupportedEncoding
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	if len(out) > limit {
		return out[:limit], true, nil
	}
	if err != nil {
		if rawTruncated && len(out) > 0 && errors.Is(err, io.ErrUnexpectedEOF) {
			return out, false, nil
		}
		return nil, false, errUnsupportedEncoding
	}
	return out, false, nil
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

type bodyInspectionResult struct {
	body              []byte
	hasBody           bool
	status            string
	contentTypeSignal string
}

func bodyPrefixBytes(r *http.Request, limit int) (bodyInspectionResult, error) {
	if r.Body == nil || r.Body == http.NoBody || isProtocolUpgrade(r) {
		return bodyInspectionResult{}, nil
	}
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return bodyInspectionResult{}, nil
	}
	if limit <= 0 {
		limit = defaultBodyInspectBytes
	}
	encodings := contentEncodings(r.Header)
	if len(encodings) > 1 || (len(encodings) == 1 && encodings[0] != "gzip" && encodings[0] != "x-gzip" && encodings[0] != "deflate") {
		return bodyInspectionResult{}, errUnsupportedEncoding
	}
	inspectBody, ctSignal := classifyContentType(r.Header.Get("Content-Type"))
	if !inspectBody && len(encodings) == 0 {
		return bodyInspectionResult{status: "skipped-binary"}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	original := r.Body
	var reader io.Reader = original
	if err != nil {
		reader = readFailure{err}
	}
	r.Body = replay{io.MultiReader(bytes.NewReader(raw), reader), original}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		return bodyInspectionResult{}, errBodyLimit
	}
	if len(raw) == 0 {
		return bodyInspectionResult{}, nil
	}
	rawTruncated := len(raw) > limit
	rawForInspect := raw
	if rawTruncated {
		rawForInspect = raw[:limit]
	}
	if len(encodings) == 1 {
		inspected, decompressedOverflow, derr := decompressPrefix(encodings[0], rawForInspect, rawTruncated, limit)
		if derr != nil {
			return bodyInspectionResult{}, derr
		}
		if !inspectBody {
			return bodyInspectionResult{status: "skipped-binary"}, nil
		}
		status := "inspected"
		if decompressedOverflow {
			status = "decompressed-overflow"
		} else if rawTruncated {
			status = "truncated"
		}
		return bodyInspectionResult{
			body:              inspected,
			hasBody:           len(inspected) > 0,
			status:            status,
			contentTypeSignal: ctSignal,
		}, nil
	}
	status := "inspected"
	if rawTruncated {
		status = "truncated"
	}
	return bodyInspectionResult{
		body:              rawForInspect,
		hasBody:           true,
		status:            status,
		contentTypeSignal: ctSignal,
	}, nil
}

func decodePercentOnce(s string, plusToSpace bool) string {
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '+' && plusToSpace {
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:i])
				changed = true
			}
			b.WriteByte(' ')
			i++
			continue
		}
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexDigit(s[i+1])
			lo, ok2 := hexDigit(s[i+2])
			if ok1 && ok2 {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte((hi << 4) | lo)
				i += 3
				continue
			}
		}
		if changed {
			b.WriteByte(s[i])
		}
		i++
	}
	if !changed {
		return s
	}
	return b.String()
}

func decodeJSONUnicodeOnce(s string) string {
	if !strings.Contains(s, `\u`) && !strings.Contains(s, `\U`) {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
			d0, ok0 := hexDigit(s[i+2])
			d1, ok1 := hexDigit(s[i+3])
			d2, ok2 := hexDigit(s[i+4])
			d3, ok3 := hexDigit(s[i+5])
			if ok0 && ok1 && ok2 && ok3 {
				r := rune(uint16(d0)<<12 | uint16(d1)<<8 | uint16(d2)<<4 | uint16(d3))
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteRune(r)
				i += 6
				continue
			}
		}
		if changed {
			b.WriteByte(s[i])
		}
		i++
	}
	if !changed {
		return s
	}
	return b.String()
}

func normalizeInput(raw string, formQuery bool, limit int) string {
	if raw == "" {
		return ""
	}
	if limit <= 0 {
		limit = defaultBodyInspectBytes
	}
	cur := raw
	if len(cur) > limit {
		cur = cur[:limit]
	}
	for pass := range maxDecodePasses {
		next := decodePercentOnce(cur, formQuery && pass == 0)
		next = decodeJSONUnicodeOnce(next)
		if len(next) > limit {
			next = next[:limit]
		}
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func extractHeaderTargets(headers http.Header) (headerValues []string, cookieText string) {
	if len(headers) == 0 {
		return nil, ""
	}
	var cb strings.Builder
	headerBytes := 0
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if strings.EqualFold(k, "Cookie") {
			for _, v := range headers[k] {
				if cb.Len() >= headerInspectionLimit {
					break
				}
				if cb.Len() > 0 {
					cb.WriteString("; ")
				}
				rem := headerInspectionLimit - cb.Len()
				if len(v) > rem {
					v = v[:rem]
				}
				cb.WriteString(v)
			}
			continue
		}
		for _, v := range headers[k] {
			if headerBytes >= headerInspectionLimit {
				break
			}
			rem := headerInspectionLimit - headerBytes
			if len(v) > rem {
				v = v[:rem]
			}
			if v != "" {
				headerValues = append(headerValues, v)
				headerBytes += len(v)
			}
		}
	}
	return headerValues, cb.String()
}

type inspectedTarget struct {
	mask targetMask
	raw  string
	norm string
}

func (p *policy) inspect(path, query string, bodies ...string) ([]Match, int) {
	if len(bodies) == 0 {
		matches, score, _ := p.inspectParts("GET", path, query, "HTTP/1.1", nil, nil, false)
		return matches, score
	}
	var bodyBytes []byte
	hasBody := bodies[0] != ""
	if hasBody {
		bodyBytes = []byte(bodies[0])
	}
	var headers http.Header
	if hasBody {
		headers = http.Header{"Content-Type": {"text/plain"}}
	}
	matches, score := p.inspectRE2(path, query, bodies[0], headers, bodies[1:]...)
	if p.waf != nil {
		cMatches, cScore, _ := p.inspectCoraza("GET", path, query, "HTTP/1.1", headers, bodyBytes, hasBody)
		matches = append(matches, cMatches...)
		score += cScore
	}
	return matches, score
}

func (p *policy) inspectRE2(path, query, body string, headers http.Header, extraBodies ...string) ([]Match, int) {
	if p.WAF == "off" || p.isPathExcluded(path) {
		return nil, 0
	}
	limit := p.bodyInspectLimit()
	headerValues, cookieText := extractHeaderTargets(headers)
	candidates := [4]inspectedTarget{
		{mask: targetPath, raw: path, norm: normalizeInput(path, false, limit)},
		{mask: targetQuery, raw: query, norm: normalizeInput(query, true, limit)},
		{mask: targetBody, raw: body, norm: normalizeInput(body, false, limit)},
		{mask: targetCookies, raw: cookieText, norm: normalizeInput(cookieText, true, limit)},
	}
	var extraBodyTargets []inspectedTarget
	for _, extra := range extraBodies {
		if extra != "" {
			extraBodyTargets = append(extraBodyTargets, inspectedTarget{mask: targetBody, raw: extra, norm: normalizeInput(extra, false, limit)})
		}
	}
	var headerTargets []inspectedTarget
	if len(headerValues) > 0 {
		headerTargets = make([]inspectedTarget, len(headerValues))
		for i, v := range headerValues {
			headerTargets[i] = inspectedTarget{mask: targetHeaders, raw: v, norm: normalizeInput(v, false, limit)}
		}
	}
	var matches []Match
	score := 0
	for _, r := range p.rules {
		if p.isRuleExcluded(r.id, path) {
			continue
		}
		matchedTarget := ""
		for i := range candidates {
			t := &candidates[i]
			if r.targets&t.mask == 0 || (t.raw == "" && t.norm == "") {
				continue
			}
			if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
				matchedTarget = targetName(t.mask)
				break
			}
		}
		if matchedTarget == "" && r.targets&targetBody != 0 {
			for i := range extraBodyTargets {
				t := &extraBodyTargets[i]
				if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
					matchedTarget = "body"
					break
				}
			}
		}
		if matchedTarget == "" && r.targets&targetHeaders != 0 {
			for i := range headerTargets {
				t := &headerTargets[i]
				if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
					matchedTarget = "headers"
					break
				}
			}
		}
		if matchedTarget != "" {
			matches = append(matches, Match{ID: r.id, Score: r.score, Target: matchedTarget})
			score += r.score
		}
	}
	return matches, score
}

func targetName(mask targetMask) string {
	switch mask {
	case targetPath:
		return "path"
	case targetQuery:
		return "query"
	case targetBody:
		return "body"
	case targetHeaders:
		return "headers"
	case targetCookies:
		return "cookies"
	default:
		return ""
	}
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

func (p *policy) inspectRequest(method, path string, r *http.Request) ([]Match, int, bool, bodyInspectionResult, error) {
	if p.WAF == "off" || p.isPathExcluded(path) {
		return nil, 0, false, bodyInspectionResult{}, nil
	}
	if isProtocolUpgrade(r) {
		return nil, 0, false, bodyInspectionResult{}, nil
	}
	bodyInfo, bodyErr := bodyPrefixBytes(r, p.bodyInspectLimit())
	if errors.Is(bodyErr, errBodyLimit) {
		return nil, 0, false, bodyInfo, bodyErr
	}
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
	matches, score, interrupted := p.inspectParts(method, path, query, proto, headers, bodyInfo.body, bodyInfo.hasBody)
	return matches, score, interrupted, bodyInfo, bodyErr
}

func (p *policy) inspectSample(method, path string, s *Sample) ([]Match, int, bool, bodyInspectionResult) {
	if p.WAF == "off" || p.isPathExcluded(path) {
		return nil, 0, false, bodyInspectionResult{}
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
	var bodyInfo bodyInspectionResult
	if s.Body != "" {
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "text/plain")
		}
		inspectBody, ctSignal := classifyContentType(headers.Get("Content-Type"))
		if inspectBody {
			limit := p.bodyInspectLimit()
			raw := []byte(s.Body)
			status := "inspected"
			if len(raw) > limit {
				raw = raw[:limit]
				status = "truncated"
			}
			bodyInfo = bodyInspectionResult{
				body:              raw,
				hasBody:           true,
				status:            status,
				contentTypeSignal: ctSignal,
			}
		} else {
			bodyInfo = bodyInspectionResult{status: "skipped-binary"}
		}
	}
	matches, score, interrupted := p.inspectParts(method, samplePath, query, "HTTP/1.1", headers, bodyInfo.body, bodyInfo.hasBody)
	return matches, score, interrupted, bodyInfo
}

func (p *policy) inspectParts(method, path, query, proto string, headers http.Header, body []byte, hasBody bool) ([]Match, int, bool) {
	if p.WAF == "off" || p.isPathExcluded(path) {
		return nil, 0, false
	}
	rawBody := ""
	var extraBodies []string
	if hasBody && len(body) > 0 {
		rawBody = string(body)
		if media, _, err := mime.ParseMediaType(headers.Get("Content-Type")); err == nil && media == "application/x-www-form-urlencoded" {
			if decoded := tolerantQueryUnescape(rawBody); decoded != rawBody {
				extraBodies = append(extraBodies, decoded)
			}
		}
	}
	matches, score := p.inspectRE2(path, query, rawBody, headers, extraBodies...)
	interrupted := false
	if p.waf != nil {
		cMatches, cScore, cInterrupted := p.inspectCoraza(method, path, query, proto, headers, body, hasBody)
		matches = append(matches, cMatches...)
		score += cScore
		interrupted = cInterrupted
	}
	return matches, score, interrupted
}

func (p *policy) inspectCoraza(method, path, query, proto string, headers http.Header, body []byte, hasBody bool) ([]Match, int, bool) {
	if p.WAF == "off" || p.waf == nil || p.isPathExcluded(path) {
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
	var matches []Match
	score := 0
	interrupted := it != nil && p.WAF == "block"
	for _, mr := range tx.MatchedRules() {
		ruleID := mr.Rule().ID()
		if ruleID >= processorRuleBaseID && ruleID <= processorRuleEndID {
			continue
		}
		if seen[ruleID] {
			continue
		}
		seen[ruleID] = true
		idStr := strconv.Itoa(ruleID)
		if p.isRuleExcluded(idStr, path) {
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
			ID:     idStr,
			Score:  ruleScore,
			Action: action,
		})
		score += ruleScore
	}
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
