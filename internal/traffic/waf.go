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

const inspectionLimit = 128 << 10

var errUnsupportedEncoding = errors.New("unsupported content encoding")

type rule struct {
	id      string
	score   int
	pattern *regexp.Regexp
}
type Match struct {
	ID     string `json:"id"`
	Score  int    `json:"score"`
	Target string `json:"target,omitempty"`
}

var curated = []rule{
	{"script-element", 5, regexp.MustCompile(`(?i)<\s*script(?:[\s>/]|$)`)},
	{"sql-union", 5, regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\b`)},
	{"parent-directory", 3, regexp.MustCompile(`(?:^|[/\\])\.\.[/\\]`)},
	{"active-uri", 3, regexp.MustCompile(`(?i)\bjavascript\s*:`)},
}
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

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

func (p *policy) inspect(path, query string, bodies ...string) ([]Match, int) {
	if p.WAF == "off" || slices.Contains(p.Exclude, path) {
		return nil, 0
	}
	type inspectTarget struct {
		name  string
		value string
	}
	decodedQuery := tolerantQueryUnescape(query)
	targets := make([]inspectTarget, 0, 3+len(bodies))
	if path != "" {
		targets = append(targets, inspectTarget{name: "path", value: path})
	}
	if query != "" {
		targets = append(targets, inspectTarget{name: "query", value: query})
	}
	if decodedQuery != "" && decodedQuery != query {
		targets = append(targets, inspectTarget{name: "query", value: decodedQuery})
	}
	for _, body := range bodies {
		if body != "" {
			targets = append(targets, inspectTarget{name: "body", value: body})
		}
	}
	var matches []Match
	score := 0
	for _, rule := range p.rules {
		for _, target := range targets {
			if rule.pattern.MatchString(target.value) {
				matches = append(matches, Match{ID: rule.id, Score: rule.score, Target: target.name})
				score += rule.score
				break
			}
		}
	}
	return matches, score
}
