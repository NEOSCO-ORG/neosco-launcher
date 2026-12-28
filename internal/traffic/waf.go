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
	"math"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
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

func parseNumericRuleID(id string) (int, bool) {
	if id == "" || len(id) > 10 || id[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(id)
	if err != nil || n <= 0 || n > math.MaxInt32 {
		return 0, false
	}
	if n >= processorRuleBaseID && n <= processorRuleEndID {
		return 0, false
	}
	return n, true
}

func validRuleReferenceID(id string) bool {
	if idPattern.MatchString(id) {
		return true
	}
	_, ok := parseNumericRuleID(id)
	return ok
}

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
		if !validRuleReferenceID(id) {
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
		if !ok || !validRuleReferenceID(ruleID) || !validExcludePath(path) {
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
		if !validRuleReferenceID(id) || wafRank(mode) < 0 {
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
			if !validRuleReferenceID(id) {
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
	engineMode := "Off"
	if p.hasActiveWAF() {
		engineMode = "DetectionOnly"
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
	removedNumeric := map[int]struct{}{}
	for _, id := range p.WAFDisabledRules {
		if n, ok := parseNumericRuleID(id); ok {
			removedNumeric[n] = struct{}{}
		}
	}
	for id, mode := range p.RuleOverrides {
		if mode == "off" {
			if n, ok := parseNumericRuleID(id); ok {
				removedNumeric[n] = struct{}{}
			}
		}
	}
	if len(removedNumeric) > 0 {
		ids := make([]int, 0, len(removedNumeric))
		for id := range removedNumeric {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			fmt.Fprintf(&sb, "SecRuleRemoveById %d\n", id)
		}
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

func matchRawOrNorm(re *regexp.Regexp, raw string, formQuery bool) bool {
	if raw == "" {
		return false
	}
	if re.MatchString(raw) {
		return true
	}
	if norm := normalizeInput(raw, formQuery, defaultBodyInspectBytes); norm != raw && re.MatchString(norm) {
		return true
	}
	return false
}

func inspectQueryPairs(re *regexp.Regexp, rawQuery string, skipParams map[string]string, applied *[]string) bool {
	if rawQuery == "" {
		return false
	}
	if len(skipParams) == 0 {
		return matchRawOrNorm(re, rawQuery, true)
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
		if matchRawOrNorm(re, rawKey, true) || (key != rawKey && re.MatchString(key)) {
			return true
		}
		if hasEq {
			if matchRawOrNorm(re, rawVal, true) {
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
		return matchRawOrNorm(re, body, media == "application/x-www-form-urlencoded")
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
				if matchRawOrNorm(re, k, false) || matchRawOrNorm(re, string(rawVal), false) {
					return true
				}
				var str string
				if json.Unmarshal(rawVal, &str) == nil && matchRawOrNorm(re, str, false) {
					return true
				}
			}
			return false
		}
	}
	return matchRawOrNorm(re, body, false)
}

func inspectHeadersFiltered(re *regexp.Regexp, headers http.Header, skipHeaders map[string]string, applied *[]string) bool {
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
			if matchRawOrNorm(re, v, false) {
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
		cMatches := p.inspectCoraza("GET", path, query, "HTTP/1.1", netip.Addr{}, headers, bodyBytes, hasBody)
		p.applyCorazaMatches(&res, inspectRequest{method: "GET", path: path}, cMatches)
	}
	return res.matches, res.score
}

func (p *policy) inspectRE2(path, query, body string, headers http.Header, extraBodies ...string) ([]Match, int) {
	res := p.inspectRE2Detailed("GET", path, query, body, netip.Addr{}, headers, extraBodies...)
	return res.matches, res.score
}

func (p *policy) inspectRE2Detailed(method, path, query, body string, ip netip.Addr, headers http.Header, extraBodies ...string) inspectResult {
	var res inspectResult
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return res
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
	reqMeta := inspectRequest{
		method:      method,
		ip:          ip,
		path:        path,
		query:       query,
		headers:     headers,
		body:        body,
		contentType: headers.Get("Content-Type"),
	}
	for _, r := range p.rules {
		mode := p.ruleMode(r.id)
		if mode == "off" || p.isRuleExcluded(r.id, path) {
			continue
		}
		skipRule := false
		var skipParams map[string]string
		var skipHeaders map[string]string
		for i := range p.exceptions {
			ex := &p.exceptions[i]
			if !ex.matchesRequestAndRule(reqMeta, r.id) {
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
		matchedTarget := ""
		for i := range candidates {
			t := &candidates[i]
			if r.targets&t.mask == 0 || (t.raw == "" && t.norm == "") {
				continue
			}
			if t.mask == targetQuery && len(skipParams) > 0 {
				if inspectQueryPairs(r.pattern, query, skipParams, &res.exceptions) {
					matchedTarget = "query"
					break
				}
				continue
			}
			if t.mask == targetBody && len(skipParams) > 0 {
				if inspectBody(r.pattern, body, reqMeta.contentType, skipParams, &res.exceptions) {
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
				if inspectHeadersFiltered(r.pattern, headers, skipHeaders, &res.exceptions) {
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
	res := p.inspectParts(method, path, query, proto, ip, headers, bodyInfo.body, bodyInfo.hasBody)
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
	if !p.hasActiveWAF() || p.isPathExcluded(path) {
		return inspectResult{}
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
	res := p.inspectRE2Detailed(method, path, query, rawBody, ip, headers, extraBodies...)
	if p.waf != nil {
		cMatches := p.inspectCoraza(method, path, query, proto, ip, headers, body, hasBody)
		reqMeta := inspectRequest{method: method, ip: ip, path: path}
		p.applyCorazaMatches(&res, reqMeta, cMatches)
	}
	return res
}

type corazaMatch struct {
	match        Match
	matchedDatas []types.MatchData
	isDeny       bool
}

func corazaMatchCovered(matchedDatas []types.MatchData, skipParams, skipHeaders map[string]string) (bool, []string) {
	if len(matchedDatas) == 0 {
		return false, nil
	}
	var labels []string
	for _, md := range matchedDatas {
		key := md.Key()
		if key == "" {
			return false, nil
		}
		var (
			label string
			ok    bool
		)
		switch md.Variable() {
		case variables.Args, variables.ArgsGet, variables.ArgsPost,
			variables.ArgsNames, variables.ArgsGetNames, variables.ArgsPostNames:
			if len(skipParams) > 0 {
				label, ok = skipParams[key]
				if !ok {
					if rest, stripped := strings.CutPrefix(key, "json."); stripped && rest != "" {
						label, ok = skipParams[rest]
					}
				}
			}
		case variables.RequestHeaders, variables.RequestHeadersNames:
			if len(skipHeaders) > 0 {
				label, ok = skipHeaders[http.CanonicalHeaderKey(key)]
			}
		default:
			return false, nil
		}
		if !ok {
			return false, nil
		}
		labels = appendUnique(labels, label)
	}
	return true, labels
}

func (p *policy) applyCorazaMatches(res *inspectResult, reqMeta inspectRequest, cMatches []corazaMatch) {
	for _, cm := range cMatches {
		mode := p.ruleMode(cm.match.ID)
		if mode == "off" {
			continue
		}
		skip := false
		var skipParams map[string]string
		var skipHeaders map[string]string
		for i := range p.exceptions {
			ex := &p.exceptions[i]
			if !ex.matchesRequestAndRule(reqMeta, cm.match.ID) {
				continue
			}
			if len(ex.params) == 0 && len(ex.headers) == 0 {
				res.exceptions = appendUnique(res.exceptions, ex.label)
				skip = true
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
		if skip {
			continue
		}
		if len(skipParams) > 0 || len(skipHeaders) > 0 {
			if covered, labels := corazaMatchCovered(cm.matchedDatas, skipParams, skipHeaders); covered {
				for _, label := range labels {
					res.exceptions = appendUnique(res.exceptions, label)
				}
				continue
			}
		}
		res.matches = append(res.matches, cm.match)
		res.score += cm.match.Score
		if mode == "block" {
			res.blockScore += cm.match.Score
			res.challengeScore += cm.match.Score
			if cm.isDeny {
				res.interrupted = true
			}
		} else if mode == "challenge" {
			res.challengeScore += cm.match.Score
		}
	}
}

func (p *policy) inspectCoraza(method, path, query, proto string, ip netip.Addr, headers http.Header, body []byte, hasBody bool) []corazaMatch {
	if !p.hasActiveWAF() || p.waf == nil || p.isPathExcluded(path) {
		return nil
	}
	tx := p.waf.NewTransaction()
	defer tx.Close()

	if ip.IsValid() {
		tx.ProcessConnection(ip.Unmap().String(), 0, "", 0)
	}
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

	byID := map[int]int{}
	var matches []corazaMatch
	for _, mr := range tx.MatchedRules() {
		ruleID := mr.Rule().ID()
		if ruleID >= processorRuleBaseID && ruleID <= processorRuleEndID {
			continue
		}
		if idx, exists := byID[ruleID]; exists {
			matches[idx].matchedDatas = append(matches[idx].matchedDatas, mr.MatchedDatas()...)
			continue
		}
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
		byID[ruleID] = len(matches)
		matches = append(matches, corazaMatch{
			match: Match{
				ID:     idStr,
				Score:  ruleScore,
				Action: action,
			},
			matchedDatas: append([]types.MatchData(nil), mr.MatchedDatas()...),
			isDeny:       isDeny,
		})
	}
	return matches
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
