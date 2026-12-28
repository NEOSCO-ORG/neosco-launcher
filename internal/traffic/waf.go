package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/netip"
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

type inspectResult struct {
	matches        []Match
	score          int
	blockScore     int
	challengeScore int
	interrupted    bool
	exceptions     []string
}

var wafHeaderNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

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
	if wafRank(p.WAF) < 0 || !slices.Contains([]string{"allow", "detect", "block"}, p.BodyOverflow) || p.BodyInspectBytes < minBodyInspectBytes || p.BodyInspectBytes > maxBodyInspectBytes || p.Threshold < 1 || p.Threshold > 100 || p.WAFParanoia < 1 || p.WAFParanoia > 4 || len(p.Rules) > maxCustomWAFRules || len(p.WAFCategories) > maxWAFBundleCategories || len(p.WAFDisabledRules) > maxDisabledWAFRules {
		return ErrPolicy
	}
	if p.ChallengeTTL < 1 || p.ChallengeTTL > 1440 || p.ChallengeDifficulty < 1 || p.ChallengeDifficulty > 24 || (p.ChallengeFallback != "detect" && p.ChallengeFallback != "block") {
		return ErrPolicy
	}
	if len(p.RuleOverrides) > 32 || len(p.WAFExceptions) > 64 {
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
			if name == "" || len(name) > 128 || !wafHeaderNamePattern.MatchString(name) {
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

func decodeJSONEscapesOnce(s string) string {
	if !strings.Contains(s, `\/`) && !strings.Contains(s, `\"`) {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '"') {
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:i])
				changed = true
			}
			b.WriteByte(s[i+1])
			i += 2
			continue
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

func decodeHTMLEntitiesOnce(s string) string {
	if !strings.ContainsRune(s, '&') {
		return s
	}
	return html.UnescapeString(s)
}

func foldSQLCommentsOnce(s string) string {
	if !strings.Contains(s, "/*") {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end >= 0 {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte(' ')
				i += 2 + end + 2
				continue
			}
			if changed {
				b.WriteString(s[i:])
			}
			break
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

func isSchemeChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'
}

func collapseSlashesOnce(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '/' && i+1 < len(s) && s[i+1] == '/' {
			if i >= 2 && s[i-1] == ':' && isSchemeChar(s[i-2]) {
				if changed {
					b.WriteString("//")
				}
				i += 2
				continue
			}
			if !changed {
				b.Grow(len(s))
				b.WriteString(s[:i])
				changed = true
			}
			b.WriteByte('/')
			i += 2
			for i < len(s) && s[i] == '/' {
				i++
			}
			continue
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
		next = decodeJSONEscapesOnce(next)
		next = decodeHTMLEntitiesOnce(next)
		next = foldSQLCommentsOnce(next)
		next = collapseSlashesOnce(next)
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

func extractHeaderTargets(headers http.Header, fallbackHost string) (headerValues []string, cookieText string) {
	if len(headers) == 0 && fallbackHost == "" {
		return nil, ""
	}
	var cb strings.Builder
	headerBytes := 0
	keys := make([]string, 0, len(headers)+1)
	hasHostKey := false
	for k := range headers {
		if k == "Host" {
			hasHostKey = true
		}
		keys = append(keys, k)
	}
	if fallbackHost != "" && !hasHostKey {
		keys = append(keys, "Host")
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
		if fallbackHost != "" && k == "Host" {
			if headerBytes < headerInspectionLimit {
				v := fallbackHost
				rem := headerInspectionLimit - headerBytes
				if len(v) > rem {
					v = v[:rem]
				}
				if v != "" {
					headerValues = append(headerValues, v)
					headerBytes += len(v)
				}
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

func (ex *wafException) matchesRequest(method, path string, ip netip.Addr) bool {
	if len(ex.methods) > 0 && !slices.Contains(ex.methods, method) {
		return false
	}
	if len(ex.paths) > 0 && !matches(ex.paths, method, path) {
		return false
	}
	if len(ex.sources) > 0 && (!ip.IsValid() || !contains(ex.sources, ip)) {
		return false
	}
	return true
}

func (ex *wafException) matchesRule(ruleID string) bool {
	return len(ex.ruleIDs) == 0 || slices.Contains(ex.ruleIDs, ruleID)
}

func (p *policy) matchingExceptions(method, path string, ip netip.Addr) []*wafException {
	if len(p.exceptions) == 0 {
		return nil
	}
	var matched []*wafException
	for i := range p.exceptions {
		ex := &p.exceptions[i]
		if ex.matchesRequest(method, path, ip) {
			matched = append(matched, ex)
		}
	}
	return matched
}

func appendUnique(list []string, item string) []string {
	if !slices.Contains(list, item) {
		return append(list, item)
	}
	return list
}

type cachedText struct {
	raw  string
	norm string
}

func makeCachedText(raw string, formQuery bool) cachedText {
	if raw == "" {
		return cachedText{}
	}
	return cachedText{
		raw:  raw,
		norm: normalizeInput(raw, formQuery, defaultBodyInspectBytes),
	}
}

func (c cachedText) match(re *regexp.Regexp) bool {
	if c.raw == "" {
		return false
	}
	if re.MatchString(c.raw) {
		return true
	}
	return c.norm != c.raw && re.MatchString(c.norm)
}

type cachedQueryPair struct {
	key    string
	rawKey cachedText
	hasEq  bool
	rawVal cachedText
}

type cachedJSONField struct {
	key    cachedText
	rawVal cachedText
	hasStr bool
	strVal cachedText
}

type cachedHeaderEntry struct {
	canonical string
	values    []cachedText
}

type cachedBodyKind uint8

const (
	cachedBodyRaw cachedBodyKind = iota
	cachedBodyForm
	cachedBodyJSON
)

type lazyTargetCache struct {
	query        string
	body         string
	bodyNorm     string
	bodyNormLim  int
	headers      http.Header
	fallbackHost string

	media       string
	mediaParsed bool

	queryPairs  []cachedQueryPair
	queryParsed bool

	bodyKind   cachedBodyKind
	formPairs  []cachedQueryPair
	jsonFields []cachedJSONField
	rawBody    cachedText
	bodyParsed bool

	cachedHeaders []cachedHeaderEntry
	headersParsed bool
}

func parseQueryPairs(rawQuery string) []cachedQueryPair {
	if rawQuery == "" {
		return nil
	}
	var pairs []cachedQueryPair
	for rawQuery != "" {
		var pair string
		if idx := strings.IndexByte(rawQuery, '&'); idx >= 0 {
			pair = rawQuery[:idx]
			rawQuery = rawQuery[idx+1:]
		} else {
			pair = rawQuery
			rawQuery = ""
		}
		if pair == "" {
			continue
		}
		rawKey, rawVal, hasEq := strings.Cut(pair, "=")
		cp := cachedQueryPair{
			key:    tolerantQueryUnescape(rawKey),
			rawKey: makeCachedText(rawKey, true),
			hasEq:  hasEq,
		}
		if hasEq {
			cp.rawVal = makeCachedText(rawVal, true)
		}
		pairs = append(pairs, cp)
	}
	return pairs
}

func matchQueryPairs(re *regexp.Regexp, pairs []cachedQueryPair, skipParams map[string]string, applied *[]string) bool {
	for i := range pairs {
		p := &pairs[i]
		if label, ok := skipParams[p.key]; ok {
			*applied = appendUnique(*applied, label)
			continue
		}
		if p.rawKey.match(re) || (p.key != p.rawKey.raw && re.MatchString(p.key)) {
			return true
		}
		if p.hasEq && p.rawVal.match(re) {
			return true
		}
	}
	return false
}

func (c *lazyTargetCache) mediaType() string {
	if !c.mediaParsed {
		c.media, _, _ = mime.ParseMediaType(c.headers.Get("Content-Type"))
		c.mediaParsed = true
	}
	return c.media
}

func (c *lazyTargetCache) inspectQuery(re *regexp.Regexp, skipParams map[string]string, applied *[]string) bool {
	if c.query == "" {
		return false
	}
	if !c.queryParsed {
		c.queryPairs = parseQueryPairs(c.query)
		c.queryParsed = true
	}
	return matchQueryPairs(re, c.queryPairs, skipParams, applied)
}

func (c *lazyTargetCache) parseBody() {
	c.bodyParsed = true
	media := c.mediaType()
	if media == "application/x-www-form-urlencoded" {
		c.bodyKind = cachedBodyForm
		c.formPairs = parseQueryPairs(c.body)
		return
	}
	if media == "application/json" || strings.HasSuffix(media, "+json") {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(c.body), &obj) == nil && obj != nil {
			c.bodyKind = cachedBodyJSON
			c.jsonFields = make([]cachedJSONField, 0, len(obj))
			for k, rawVal := range obj {
				field := cachedJSONField{
					key:    makeCachedText(k, false),
					rawVal: makeCachedText(string(rawVal), false),
				}
				if len(rawVal) >= 2 && rawVal[0] == '"' {
					var str string
					if json.Unmarshal(rawVal, &str) == nil {
						field.hasStr = true
						field.strVal = makeCachedText(str, false)
					}
				}
				c.jsonFields = append(c.jsonFields, field)
			}
			return
		}
	}
	c.bodyKind = cachedBodyRaw
	if c.bodyNormLim == defaultBodyInspectBytes {
		c.rawBody = cachedText{raw: c.body, norm: c.bodyNorm}
	} else {
		c.rawBody = makeCachedText(c.body, false)
	}
}

func (c *lazyTargetCache) inspectBody(re *regexp.Regexp, skipParams map[string]string, applied *[]string) bool {
	if c.body == "" {
		return false
	}
	if !c.bodyParsed {
		c.parseBody()
	}
	switch c.bodyKind {
	case cachedBodyForm:
		return matchQueryPairs(re, c.formPairs, skipParams, applied)
	case cachedBodyJSON:
		for i := range c.jsonFields {
			f := &c.jsonFields[i]
			if label, ok := skipParams[f.key.raw]; ok {
				*applied = appendUnique(*applied, label)
				continue
			}
			if f.key.match(re) || f.rawVal.match(re) || (f.hasStr && f.strVal.match(re)) {
				return true
			}
		}
		return false
	default:
		return c.rawBody.match(re)
	}
}

func (c *lazyTargetCache) parseHeaders() {
	c.headersParsed = true
	if len(c.headers) == 0 && c.fallbackHost == "" {
		return
	}
	entries := make([]cachedHeaderEntry, 0, len(c.headers)+1)
	for name, vals := range c.headers {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Cookie" || canonical == "Authorization" {
			continue
		}
		if c.fallbackHost != "" && name == "Host" {
			continue
		}
		cachedVals := make([]cachedText, len(vals))
		for i, v := range vals {
			cachedVals[i] = makeCachedText(v, false)
		}
		entries = append(entries, cachedHeaderEntry{
			canonical: canonical,
			values:    cachedVals,
		})
	}
	if c.fallbackHost != "" {
		entries = append(entries, cachedHeaderEntry{
			canonical: "Host",
			values:    []cachedText{makeCachedText(c.fallbackHost, false)},
		})
	}
	c.cachedHeaders = entries
}

func (c *lazyTargetCache) inspectHeaders(re *regexp.Regexp, skipHeaders map[string]string, applied *[]string) bool {
	if !c.headersParsed {
		c.parseHeaders()
	}
	for i := range c.cachedHeaders {
		h := &c.cachedHeaders[i]
		if label, ok := skipHeaders[h.canonical]; ok {
			*applied = appendUnique(*applied, label)
			continue
		}
		for j := range h.values {
			if h.values[j].match(re) {
				return true
			}
		}
	}
	return false
}

func (p *policy) inspect(path, query string, bodies ...string) ([]Match, int) {
	if len(bodies) == 0 {
		res := p.inspectParts("GET", path, query, "HTTP/1.1", netip.Addr{}, nil, nil, false)
		return res.matches, res.score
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
	res := p.inspectRE2Detailed("GET", path, query, bodies[0], netip.Addr{}, headers, bodies[1:]...)
	if p.waf != nil {
		cMatches, cScore, _ := p.inspectCoraza("GET", path, query, "HTTP/1.1", headers, bodyBytes, hasBody)
		res.matches = append(res.matches, cMatches...)
		res.score += cScore
	}
	return res.matches, res.score
}

func (p *policy) inspectRE2(path, query, body string, headers http.Header, extraBodies ...string) ([]Match, int) {
	res := p.inspectRE2Detailed("GET", path, query, body, netip.Addr{}, headers, extraBodies...)
	return res.matches, res.score
}

func (p *policy) inspectRE2Detailed(method, path, query, body string, ip netip.Addr, headers http.Header, extraBodies ...string) inspectResult {
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return inspectResult{}
	}
	matchedExceptions := p.matchingExceptions(method, path, ip)
	return p.inspectRE2WithContext(path, query, body, headers, "", "", false, matchedExceptions, extraBodies...)
}

func (p *policy) inspectRE2WithContext(path, query, body string, headers http.Header, fallbackHost, media string, mediaParsed bool, matchedExceptions []*wafException, extraBodies ...string) inspectResult {
	var res inspectResult
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return res
	}
	limit := p.bodyInspectLimit()
	headerValues, cookieText := extractHeaderTargets(headers, fallbackHost)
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

	var (
		globalSkipAll      bool
		globalSkipAllLabel string
		globalSkipParams   map[string]string
		globalSkipHeaders  map[string]string
		ruleExceptions     []*wafException
	)
	for _, ex := range matchedExceptions {
		if len(ex.ruleIDs) > 0 {
			ruleExceptions = append(ruleExceptions, ex)
			continue
		}
		if globalSkipAll {
			continue
		}
		if len(ex.params) == 0 && len(ex.headers) == 0 {
			globalSkipAll = true
			globalSkipAllLabel = ex.label
			globalSkipParams = nil
			globalSkipHeaders = nil
			continue
		}
		for param := range ex.params {
			if globalSkipParams == nil {
				globalSkipParams = make(map[string]string, len(ex.params))
			}
			if _, exists := globalSkipParams[param]; !exists {
				globalSkipParams[param] = ex.label
			}
		}
		for hdr := range ex.headers {
			if globalSkipHeaders == nil {
				globalSkipHeaders = make(map[string]string, len(ex.headers))
			}
			if _, exists := globalSkipHeaders[hdr]; !exists {
				globalSkipHeaders[hdr] = ex.label
			}
		}
	}

	cache := lazyTargetCache{
		query:        query,
		body:         body,
		bodyNorm:     candidates[2].norm,
		bodyNormLim:  limit,
		headers:      headers,
		fallbackHost: fallbackHost,
		media:        media,
		mediaParsed:  mediaParsed,
	}

	for _, r := range p.rules {
		mode := p.ruleMode(r.id)
		if mode == "off" || p.isRuleExcluded(r.id, path) {
			continue
		}
		skipRule := false
		var skipParams map[string]string
		var skipHeaders map[string]string
		if len(matchedExceptions) > 0 {
			hasRuleSpecific := false
			for _, ex := range ruleExceptions {
				if slices.Contains(ex.ruleIDs, r.id) {
					hasRuleSpecific = true
					break
				}
			}
			if !hasRuleSpecific {
				if globalSkipAll {
					res.exceptions = appendUnique(res.exceptions, globalSkipAllLabel)
					skipRule = true
				} else {
					skipParams = globalSkipParams
					skipHeaders = globalSkipHeaders
				}
			} else {
				for _, ex := range matchedExceptions {
					if !ex.matchesRule(r.id) {
						continue
					}
					if len(ex.params) == 0 && len(ex.headers) == 0 {
						res.exceptions = appendUnique(res.exceptions, ex.label)
						skipRule = true
						break
					}
					for param := range ex.params {
						if skipParams == nil {
							skipParams = make(map[string]string, len(ex.params))
						}
						if _, exists := skipParams[param]; !exists {
							skipParams[param] = ex.label
						}
					}
					for hdr := range ex.headers {
						if skipHeaders == nil {
							skipHeaders = make(map[string]string, len(ex.headers))
						}
						if _, exists := skipHeaders[hdr]; !exists {
							skipHeaders[hdr] = ex.label
						}
					}
				}
			}
		}
		if skipRule {
			continue
		}
		matchedTarget := ""
		for i := range candidates {
			t := &candidates[i]
			if r.targets&t.mask == 0 || (t.raw == "" && t.norm == "") {
				continue
			}
			if t.mask == targetQuery && len(skipParams) > 0 {
				if cache.inspectQuery(r.pattern, skipParams, &res.exceptions) {
					matchedTarget = "query"
					break
				}
				continue
			}
			if t.mask == targetBody && len(skipParams) > 0 {
				if cache.inspectBody(r.pattern, skipParams, &res.exceptions) {
					matchedTarget = "body"
					break
				}
				continue
			}
			if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
				matchedTarget = targetName(t.mask)
				break
			}
		}
		if matchedTarget == "" && r.targets&targetBody != 0 && len(skipParams) == 0 {
			for i := range extraBodyTargets {
				t := &extraBodyTargets[i]
				if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
					matchedTarget = "body"
					break
				}
			}
		}
		if matchedTarget == "" && r.targets&targetHeaders != 0 {
			if len(skipHeaders) > 0 {
				if cache.inspectHeaders(r.pattern, skipHeaders, &res.exceptions) {
					matchedTarget = "headers"
				}
			} else {
				for i := range headerTargets {
					t := &headerTargets[i]
					if (t.raw != "" && r.pattern.MatchString(t.raw)) || (t.norm != "" && t.norm != t.raw && r.pattern.MatchString(t.norm)) {
						matchedTarget = "headers"
						break
					}
				}
			}
		}
		if matchedTarget != "" {
			res.matches = append(res.matches, Match{ID: r.id, Score: r.score, Target: matchedTarget})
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

func (p *policy) inspectHTTPRequest(method, path string, ip netip.Addr, r *http.Request) (inspectResult, bodyInspectionResult, error) {
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return inspectResult{}, bodyInspectionResult{}, nil
	}
	if isProtocolUpgrade(r) {
		return inspectResult{}, bodyInspectionResult{}, nil
	}
	bodyInfo, bodyErr := bodyPrefixBytes(r, p.bodyInspectLimit())
	if errors.Is(bodyErr, errBodyLimit) {
		return inspectResult{}, bodyInfo, bodyErr
	}
	fallbackHost := ""
	if r.Host != "" && r.Header.Get("Host") == "" {
		fallbackHost = r.Host
	}
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	query := ""
	if r.URL != nil {
		query = r.URL.RawQuery
	}
	res := p.inspectPartsWithHost(method, path, query, proto, ip, r.Header, fallbackHost, bodyInfo.body, bodyInfo.hasBody)
	return res, bodyInfo, bodyErr
}

func (p *policy) inspectSample(method, path string, ip netip.Addr, s *Sample) (inspectResult, bodyInspectionResult) {
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return inspectResult{}, bodyInspectionResult{}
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
	if s.ContentType != "" && headers.Get("Content-Type") == "" {
		headers.Set("Content-Type", s.ContentType)
	}
	if len(s.Cookies) > 0 {
		cookieKeys := make([]string, 0, len(s.Cookies))
		for k := range s.Cookies {
			cookieKeys = append(cookieKeys, k)
		}
		slices.Sort(cookieKeys)
		parts := make([]string, 0, len(cookieKeys))
		for _, k := range cookieKeys {
			name := strings.TrimSpace(k)
			if name != "" {
				parts = append(parts, name+"="+s.Cookies[k])
			}
		}
		if len(parts) > 0 {
			cookieStr := strings.Join(parts, "; ")
			if existing := headers.Get("Cookie"); existing != "" {
				headers.Set("Cookie", existing+"; "+cookieStr)
			} else {
				headers.Set("Cookie", cookieStr)
			}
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
	res := p.inspectParts(method, samplePath, query, "HTTP/1.1", ip, headers, bodyInfo.body, bodyInfo.hasBody)
	return res, bodyInfo
}

func (p *policy) inspectParts(method, path, query, proto string, ip netip.Addr, headers http.Header, body []byte, hasBody bool) inspectResult {
	return p.inspectPartsWithHost(method, path, query, proto, ip, headers, "", body, hasBody)
}

func (p *policy) inspectPartsWithHost(method, path, query, proto string, ip netip.Addr, headers http.Header, fallbackHost string, body []byte, hasBody bool) inspectResult {
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return inspectResult{}
	}
	rawBody := ""
	var extraBodies []string
	media := ""
	mediaParsed := false
	if hasBody && len(body) > 0 {
		rawBody = string(body)
		media, _, _ = mime.ParseMediaType(headers.Get("Content-Type"))
		mediaParsed = true
		if media == "application/x-www-form-urlencoded" {
			if decoded := tolerantQueryUnescape(rawBody); decoded != rawBody {
				extraBodies = append(extraBodies, decoded)
			}
		}
	}
	matchedExceptions := p.matchingExceptions(method, path, ip)
	res := p.inspectRE2WithContext(path, query, rawBody, headers, fallbackHost, media, mediaParsed, matchedExceptions, extraBodies...)
	if p.waf != nil {
		cMatches, _, cInterrupted := p.inspectCorazaWithHost(method, path, query, proto, headers, fallbackHost, body, hasBody)
		for _, m := range cMatches {
			mode := p.ruleMode(m.ID)
			if mode == "off" {
				continue
			}
			skip := false
			for _, ex := range matchedExceptions {
				if len(ex.params) == 0 && len(ex.headers) == 0 && ex.matchesRule(m.ID) {
					res.exceptions = appendUnique(res.exceptions, ex.label)
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			res.matches = append(res.matches, m)
			res.score += m.Score
			if mode == "block" {
				res.blockScore += m.Score
				res.challengeScore += m.Score
			} else if mode == "challenge" {
				res.challengeScore += m.Score
			}
		}
		res.interrupted = cInterrupted
	}
	return res
}

func (p *policy) inspectCoraza(method, path, query, proto string, headers http.Header, body []byte, hasBody bool) ([]Match, int, bool) {
	return p.inspectCorazaWithHost(method, path, query, proto, headers, "", body, hasBody)
}

func (p *policy) inspectCorazaWithHost(method, path, query, proto string, headers http.Header, fallbackHost string, body []byte, hasBody bool) ([]Match, int, bool) {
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
		if fallbackHost != "" && name == "Host" {
			continue
		}
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	if fallbackHost != "" {
		tx.AddRequestHeader("Host", fallbackHost)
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
