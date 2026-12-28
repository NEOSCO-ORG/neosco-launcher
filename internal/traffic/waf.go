package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	inspectionLimit       = 128 << 10
	headerInspectionLimit = 32 << 10
	maxCustomWAFRules     = 64
	maxDisabledWAFRules   = 256
	maxDecodePasses       = 3
)

var errUnsupportedEncoding = errors.New("unsupported content encoding")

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
}
type CuratedRule struct {
	ID          string `json:"id"`
	Score       int    `json:"score"`
	Description string `json:"description"`
	Pattern     string `json:"pattern"`
}

var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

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
	if !slices.Contains([]string{"off", "detect", "block"}, p.WAF) || p.Threshold < 1 || p.Threshold > 100 || p.WAFParanoia < 1 || p.WAFParanoia > 4 || len(p.Rules) > maxCustomWAFRules || len(p.WAFCategories) > maxWAFBundleCategories || len(p.WAFDisabledRules) > maxDisabledWAFRules {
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

func bodyPrefix(r *http.Request) (string, string, error) {
	if r.Body == nil || r.Body == http.NoBody || isProtocolUpgrade(r) {
		return "", "", nil
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !(strings.HasPrefix(media, "text/") || media == "application/json" || strings.HasSuffix(media, "+json") || media == "application/x-www-form-urlencoded") {
		return "", "", nil
	}
	encodings := contentEncodings(r.Header)
	if len(encodings) > 0 {
		if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
			return "", "", nil
		}
		if len(encodings) > 1 || (encodings[0] != "gzip" && encodings[0] != "x-gzip" && encodings[0] != "deflate") {
			return "", "", errUnsupportedEncoding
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
			return "", "", nil
		}
		inspected, err = decompressPrefix(encodings[0], raw)
		if err != nil {
			return "", "", err
		}
	}
	rawBody := string(inspected)
	if media == "application/x-www-form-urlencoded" {
		if decoded := tolerantQueryUnescape(rawBody); decoded != rawBody {
			return rawBody, decoded, nil
		}
	}
	return rawBody, "", nil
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

func normalizeInput(raw string, formQuery bool) string {
	if raw == "" {
		return ""
	}
	cur := raw
	if len(cur) > inspectionLimit {
		cur = cur[:inspectionLimit]
	}
	for pass := range maxDecodePasses {
		next := decodePercentOnce(cur, formQuery && pass == 0)
		next = decodeJSONUnicodeOnce(next)
		if len(next) > inspectionLimit {
			next = next[:inspectionLimit]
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
		return p.inspectRequest(path, query, "", nil)
	}
	return p.inspectRequest(path, query, bodies[0], nil, bodies[1:]...)
}

func (p *policy) inspectRequest(path, query, body string, headers http.Header, extraBodies ...string) ([]Match, int) {
	if p.WAF == "off" || p.isPathExcluded(path) {
		return nil, 0
	}
	headerValues, cookieText := extractHeaderTargets(headers)
	candidates := [4]inspectedTarget{
		{mask: targetPath, raw: path, norm: normalizeInput(path, false)},
		{mask: targetQuery, raw: query, norm: normalizeInput(query, true)},
		{mask: targetBody, raw: body, norm: normalizeInput(body, false)},
		{mask: targetCookies, raw: cookieText, norm: normalizeInput(cookieText, true)},
	}
	var extraBodyTargets []inspectedTarget
	for _, extra := range extraBodies {
		if extra != "" {
			extraBodyTargets = append(extraBodyTargets, inspectedTarget{mask: targetBody, raw: extra, norm: normalizeInput(extra, false)})
		}
	}
	var headerTargets []inspectedTarget
	if len(headerValues) > 0 {
		headerTargets = make([]inspectedTarget, len(headerValues))
		for i, v := range headerValues {
			headerTargets[i] = inspectedTarget{mask: targetHeaders, raw: v, norm: normalizeInput(v, false)}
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
