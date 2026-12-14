package traffic

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const inspectionLimit = 128 << 10

type rule struct {
	id      string
	score   int
	pattern *regexp.Regexp
}
type Match struct {
	ID    string `json:"id"`
	Score int    `json:"score"`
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
func bodyPrefix(r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody || r.Header.Get("Content-Encoding") != "" || r.Header.Get("Upgrade") != "" {
		return ""
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !(strings.HasPrefix(media, "text/") || media == "application/json" || strings.HasSuffix(media, "+json") || media == "application/x-www-form-urlencoded") {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, inspectionLimit))
	original := r.Body
	var reader io.Reader = original
	if err != nil {
		reader = readFailure{err}
	}
	r.Body = replay{io.MultiReader(bytes.NewReader(raw), reader), original}
	if media == "application/x-www-form-urlencoded" {
		if decoded, err := url.QueryUnescape(string(raw)); err == nil {
			return decoded
		}
	}
	return string(raw)
}

func (p *policy) inspect(path, query, body string) ([]Match, int) {
	if p.WAF == "off" || slices.Contains(p.Exclude, path) {
		return nil, 0
	}
	decoded, err := url.QueryUnescape(query)
	if err != nil {
		decoded = query
	}
	var matches []Match
	score := 0
	for _, rule := range p.rules {
		if rule.pattern.MatchString(path) || rule.pattern.MatchString(decoded) || rule.pattern.MatchString(body) {
			matches = append(matches, Match{rule.id, rule.score})
			score += rule.score
		}
	}
	return matches, score
}
