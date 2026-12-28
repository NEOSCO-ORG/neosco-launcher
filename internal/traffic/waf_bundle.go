package traffic

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

//go:embed waf_baseline.json
var embeddedWAFBundleJSON []byte

const (
	wafBundleCacheFile       = "waf-rules.json"
	wafBundleRefreshInterval = 24 * time.Hour
	wafBundleCheckInterval   = time.Hour
	wafBundleRetryInterval   = 15 * time.Minute
	wafBundleDownloadTimeout = 15 * time.Second
	maxWAFBundleBytes        = 2 << 20
	maxWAFBundleRules        = 2048
	maxWAFBundleCategories   = 64
	maxWAFBundlePatternLen   = 1024
)

// defaultWAFPublicKeyBase64 is the pinned Ed25519 public key used to verify
// signed WAF rule bundle updates when no override key is configured.
const defaultWAFPublicKeyBase64 = "aL7g7jY6v9i9G2p5B0n2yP6L3k9mJ4q1w8E5r7T2u0I="

var (
	ErrWAFBundleURL          = errors.New("WAF bundle source must be an HTTPS URL ending in .json without credentials, query or fragment")
	ErrWAFBundleKey          = errors.New("WAF bundle public key must be a valid Base64-encoded Ed25519 key")
	ErrWAFBundleSignature    = errors.New("WAF rule bundle signature verification failed")
	ErrWAFBundleSchema       = errors.New("WAF rule bundle format or schema is invalid")
	ErrWAFBundleRegex        = errors.New("WAF rule bundle contains an invalid or empty-matching regular expression")
	ErrWAFBundleRollback     = errors.New("WAF rule bundle is older than the active or embedded baseline")
	ErrWAFBundleIncompatible = errors.New("WAF rule bundle is incompatible with stored policies")
	errWAFBundleDownload     = errors.New("WAF rule bundle source is unreachable")
	errWAFBundleLimit        = errors.New("WAF rule bundle exceeds size limits")
)

type WAFCategory struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type WAFRule struct {
	ID          string   `json:"id"`
	Category    string   `json:"category"`
	Description string   `json:"description,omitempty"`
	Pattern     string   `json:"pattern"`
	Targets     []string `json:"targets"`
	Paranoia    int      `json:"paranoia"`
	Score       int      `json:"score"`
}

type WAFBundle struct {
	Schema      int           `json:"schema"`
	Version     string        `json:"version"`
	PublishedAt string        `json:"publishedAt"`
	Categories  []WAFCategory `json:"categories"`
	Rules       []WAFRule     `json:"rules"`
}

type WAFBundleEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type WAFBundleStatus struct {
	Version     string   `json:"version"`
	Source      string   `json:"source"`
	Rules       int      `json:"rules"`
	Categories  []string `json:"categories"`
	UpdatedAt   int64    `json:"updatedAt,omitempty"`
	PublishedAt string   `json:"publishedAt,omitempty"`
	RemoteURL   string   `json:"remoteUrl,omitempty"`
	Failed      bool     `json:"failed"`
	Error       string   `json:"error,omitempty"`
}

type wafBundle struct {
	version         string
	publishedAt     string
	publishedAtTime time.Time
	categories      []WAFCategory
	categoryIDs     []string
	rules           []rule
	ruleIDs         map[string]bool
}

type wafBundleState struct {
	bundle    *wafBundle
	source    string
	updatedAt int64
	failed    bool
	lastError string
}

var embeddedWAFBundle = sync.OnceValue(func() *wafBundle {
	b, err := compileWAFBundleJSON(embeddedWAFBundleJSON)
	if err != nil {
		panic("invalid embedded WAF baseline bundle: " + err.Error())
	}
	return b
})

func defaultWAFCategories() []string {
	return defaultWAFCategoriesForBundle(embeddedWAFBundle())
}

func defaultWAFCategoriesForBundle(b *wafBundle) []string {
	if b == nil {
		b = embeddedWAFBundle()
	}
	return slices.Clone(b.categoryIDs)
}

func defaultWAFPublicKeys() []ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(defaultWAFPublicKeyBase64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return []ed25519.PublicKey{ed25519.PublicKey(raw)}
}

// ParseWAFBundleURL parses an optional remote WAF rule bundle URL. Empty or
// "off" disables automatic remote downloads and keeps the embedded baseline
// active offline.
func ParseWAFBundleURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "off") {
		return "", nil
	}
	if err := validateWAFBundleURL(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func validateWAFBundleURL(raw string) error {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\\r\n\t ") {
		return ErrWAFBundleURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || !strings.HasSuffix(strings.ToLower(u.Path), ".json") {
		return ErrWAFBundleURL
	}
	return nil
}

// ParseWAFPublicKeys parses comma- or whitespace-separated Base64 Ed25519
// public keys. Empty returns the built-in pinned public keys.
func ParseWAFPublicKeys(raw string) ([]ed25519.PublicKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultWAFPublicKeys(), nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 || len(fields) > 8 {
		return nil, ErrWAFBundleKey
	}
	keys := make([]ed25519.PublicKey, 0, len(fields))
	for _, field := range fields {
		decoded, err := base64.StdEncoding.DecodeString(field)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, ErrWAFBundleKey
		}
		keys = append(keys, ed25519.PublicKey(decoded))
	}
	return keys, nil
}

// SignWAFBundle validates a declarative WAF bundle and returns a signed
// Ed25519 JSON envelope.
func SignWAFBundle(bundle WAFBundle, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize || !privateKey.Equal(ed25519.NewKeyFromSeed(privateKey.Seed())) {
		return nil, ErrWAFBundleKey
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return nil, ErrWAFBundleSchema
	}
	if _, err := compileWAFBundleJSON(payload); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(privateKey, payload)
	return json.Marshal(WAFBundleEnvelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
}

// ParseSignedWAFBundle verifies a signed WAF bundle envelope against one of
// the pinned Ed25519 public keys, validates its schema, and compiles all RE2
// regular expressions before returning the immutable bundle.
func ParseSignedWAFBundle(data []byte, keys []ed25519.PublicKey) (*wafBundle, error) {
	if len(keys) == 0 {
		return nil, ErrWAFBundleKey
	}
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize {
			return nil, ErrWAFBundleKey
		}
	}
	if len(data) == 0 || len(data) > maxWAFBundleBytes {
		return nil, errWAFBundleLimit
	}
	var env WAFBundleEnvelope
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || dec.Decode(new(any)) != io.EOF || env.Payload == "" || env.Signature == "" {
		return nil, ErrWAFBundleSchema
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || len(payload) == 0 || len(payload) > maxWAFBundleBytes {
		return nil, ErrWAFBundleSchema
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrWAFBundleSignature
	}
	verified := false
	for _, key := range keys {
		if ed25519.Verify(key, payload, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrWAFBundleSignature
	}
	return compileWAFBundleJSON(payload)
}

func compileWAFBundleJSON(payload []byte) (*wafBundle, error) {
	var raw WAFBundle
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, ErrWAFBundleSchema
	}
	if raw.Schema != 1 || strings.TrimSpace(raw.Version) == "" || len(raw.Version) > 64 {
		return nil, ErrWAFBundleSchema
	}
	var publishedAtTime time.Time
	if raw.PublishedAt != "" {
		t, err := time.Parse(time.RFC3339, raw.PublishedAt)
		if err != nil {
			return nil, ErrWAFBundleSchema
		}
		publishedAtTime = t
	}
	if len(raw.Categories) == 0 || len(raw.Categories) > maxWAFBundleCategories {
		return nil, ErrWAFBundleSchema
	}
	if len(raw.Rules) == 0 || len(raw.Rules) > maxWAFBundleRules {
		return nil, ErrWAFBundleSchema
	}
	catSeen := make(map[string]bool, len(raw.Categories))
	categories := make([]WAFCategory, 0, len(raw.Categories))
	categoryIDs := make([]string, 0, len(raw.Categories))
	for _, c := range raw.Categories {
		if !idPattern.MatchString(c.ID) || strings.TrimSpace(c.Name) == "" || len(c.Name) > 128 || len(c.Description) > 512 || catSeen[c.ID] {
			return nil, ErrWAFBundleSchema
		}
		catSeen[c.ID] = true
		categories = append(categories, c)
		categoryIDs = append(categoryIDs, c.ID)
	}
	ruleSeen := make(map[string]bool, len(raw.Rules))
	compiled := make([]rule, 0, len(raw.Rules))
	for _, r := range raw.Rules {
		if !idPattern.MatchString(r.ID) || ruleSeen[r.ID] || !catSeen[r.Category] {
			return nil, ErrWAFBundleSchema
		}
		if r.Paranoia < 1 || r.Paranoia > 4 || r.Score < 1 || r.Score > 100 {
			return nil, ErrWAFBundleSchema
		}
		if len(r.Pattern) == 0 || len(r.Pattern) > maxWAFBundlePatternLen || len(r.Targets) == 0 {
			return nil, ErrWAFBundleSchema
		}
		mask, ok := parseTargetMask(r.Targets)
		if !ok {
			return nil, ErrWAFBundleSchema
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil || re.MatchString("") {
			return nil, ErrWAFBundleRegex
		}
		ruleSeen[r.ID] = true
		compiled = append(compiled, rule{
			id:          r.ID,
			category:    r.Category,
			description: r.Description,
			paranoia:    r.Paranoia,
			score:       r.Score,
			targets:     mask,
			pattern:     re,
		})
	}
	return &wafBundle{
		version:         raw.Version,
		publishedAt:     raw.PublishedAt,
		publishedAtTime: publishedAtTime,
		categories:      categories,
		categoryIDs:     categoryIDs,
		rules:           compiled,
		ruleIDs:         ruleSeen,
	}, nil
}

// ConfigureWAFBundle sets the optional remote signed rule bundle URL, pinned
// Ed25519 public keys, and HTTP transport. An empty sourceURL disables remote
// downloads and keeps local/embedded behavior active.
func (e *Engine) ConfigureWAFBundle(sourceURL string, keys []ed25519.PublicKey, transport http.RoundTripper) error {
	if sourceURL != "" {
		if err := validateWAFBundleURL(sourceURL); err != nil {
			return err
		}
	}
	if len(keys) == 0 {
		keys = defaultWAFPublicKeys()
	}
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return ErrWAFBundleKey
		}
	}
	e.sourceMu.Lock()
	e.wafSourceURL = sourceURL
	e.wafPublicKeys = slices.Clone(keys)
	e.wafTransport = transport
	e.sourceMu.Unlock()
	if e.db != nil {
		_ = e.loadWAFBundle()
	}
	return nil
}

func (e *Engine) wafSource() (string, []ed25519.PublicKey, http.RoundTripper) {
	e.sourceMu.RLock()
	defer e.sourceMu.RUnlock()
	keys := e.wafPublicKeys
	if len(keys) == 0 {
		keys = defaultWAFPublicKeys()
	}
	return e.wafSourceURL, slices.Clone(keys), e.wafTransport
}

func (e *Engine) activeWAFBundle() *wafBundle {
	if e != nil {
		if state := e.wafBundle.Load(); state != nil && state.bundle != nil {
			return state.bundle
		}
	}
	return embeddedWAFBundle()
}

func wafFailureMessage(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "WAF rule bundle download timed out."
	case errors.Is(err, context.Canceled):
		return "WAF rule bundle download was cancelled."
	case errors.Is(err, ErrWAFBundleSignature), errors.Is(err, ErrWAFBundleSchema), errors.Is(err, ErrWAFBundleRegex), errors.Is(err, ErrWAFBundleRollback), errors.Is(err, ErrWAFBundleIncompatible), errors.Is(err, ErrWAFBundleURL), errors.Is(err, ErrWAFBundleKey), errors.Is(err, errWAFBundleDownload), errors.Is(err, errWAFBundleLimit):
		return err.Error()
	default:
		return "Could not update WAF rule bundle. Check outbound HTTPS access and try again."
	}
}

func (e *Engine) setWAFBundleFailure(err error) {
	cur := e.wafBundle.Load()
	next := &wafBundleState{
		bundle:    embeddedWAFBundle(),
		source:    "embedded",
		failed:    true,
		lastError: wafFailureMessage(err),
	}
	if cur != nil && cur.bundle != nil {
		next.bundle = cur.bundle
		next.source = cur.source
		next.updatedAt = cur.updatedAt
	}
	e.wafBundle.Store(next)
}

func compareNumericSegment(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func isASCIIUnsignedInt(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareWAFBundleVersion(a, b string) int {
	normalize := func(v string) (core, pre string) {
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
			v = v[1:]
		}
		if idx := strings.IndexByte(v, '+'); idx >= 0 {
			v = v[:idx]
		}
		if idx := strings.IndexByte(v, '-'); idx >= 0 {
			return v[:idx], v[idx+1:]
		}
		return v, ""
	}
	coreA, preA := normalize(a)
	coreB, preB := normalize(b)
	partsA := strings.Split(coreA, ".")
	partsB := strings.Split(coreB, ".")
	maxLen := max(len(partsA), len(partsB))
	for i := 0; i < maxLen; i++ {
		var segA, segB string
		if i < len(partsA) {
			segA = partsA[i]
		}
		if i < len(partsB) {
			segB = partsB[i]
		}
		if segA == "" && isASCIIUnsignedInt(segB) {
			segA = "0"
		}
		if segB == "" && isASCIIUnsignedInt(segA) {
			segB = "0"
		}
		var cmp int
		if isASCIIUnsignedInt(segA) && isASCIIUnsignedInt(segB) {
			cmp = compareNumericSegment(segA, segB)
		} else {
			cmp = strings.Compare(segA, segB)
		}
		if cmp != 0 {
			return cmp
		}
	}
	if preA == preB {
		return 0
	}
	if preA == "" {
		return 1
	}
	if preB == "" {
		return -1
	}
	prePartsA := strings.Split(preA, ".")
	prePartsB := strings.Split(preB, ".")
	minPre := min(len(prePartsA), len(prePartsB))
	for i := 0; i < minPre; i++ {
		var cmp int
		if isASCIIUnsignedInt(prePartsA[i]) && isASCIIUnsignedInt(prePartsB[i]) {
			cmp = compareNumericSegment(prePartsA[i], prePartsB[i])
		} else {
			cmp = strings.Compare(prePartsA[i], prePartsB[i])
		}
		if cmp != 0 {
			return cmp
		}
	}
	if len(prePartsA) < len(prePartsB) {
		return -1
	}
	if len(prePartsA) > len(prePartsB) {
		return 1
	}
	return 0
}

func checkWAFBundleFreshness(candidate, ref *wafBundle) error {
	if candidate == nil || ref == nil {
		return nil
	}
	if !ref.publishedAtTime.IsZero() {
		if candidate.publishedAtTime.IsZero() || candidate.publishedAtTime.Before(ref.publishedAtTime) {
			return fmt.Errorf("%w: publishedAt %q is earlier than %q", ErrWAFBundleRollback, candidate.publishedAt, ref.publishedAt)
		}
	}
	if compareWAFBundleVersion(candidate.version, ref.version) < 0 {
		return fmt.Errorf("%w: version %q is lower than %q", ErrWAFBundleRollback, candidate.version, ref.version)
	}
	return nil
}

func (e *Engine) validateWAFBundlePolicies(candidate *wafBundle) error {
	e.mu.RLock()
	layers := maps.Clone(e.layers)
	e.mu.RUnlock()

	keys := make([]string, 0, len(layers)+1)
	hasGlobal := false
	for key := range layers {
		if key == "*" {
			hasGlobal = true
		}
		keys = append(keys, key)
	}
	if !hasGlobal {
		keys = append(keys, "*")
	}
	slices.SortFunc(keys, func(a, b string) int {
		if a == "*" && b != "*" {
			return -1
		}
		if b == "*" && a != "*" {
			return 1
		}
		return strings.Compare(a, b)
	})

	var invalidScopes []string
	for _, key := range keys {
		var env, app string
		if key != "*" {
			if eName, aName, ok := strings.Cut(key, "/"); ok {
				env, app = eName, aName
			} else {
				env = key
			}
		}
		if _, view := resolveWithBundle(layers, env, app, candidate); view.Invalid {
			invalidScopes = append(invalidScopes, key)
		}
	}
	if len(invalidScopes) > 0 {
		return fmt.Errorf("%w (affected scopes: %s)", ErrWAFBundleIncompatible, strings.Join(invalidScopes, ", "))
	}
	return nil
}

func (e *Engine) validateCandidateWAFBundle(candidate *wafBundle) error {
	embedded := embeddedWAFBundle()
	if err := checkWAFBundleFreshness(candidate, embedded); err != nil {
		return err
	}
	if cur := e.wafBundle.Load(); cur != nil && cur.bundle != nil && cur.bundle != embedded {
		if err := checkWAFBundleFreshness(candidate, cur.bundle); err != nil {
			return err
		}
	}
	return e.validateWAFBundlePolicies(candidate)
}

func (e *Engine) loadWAFBundle() error {
	if e.db == nil {
		e.wafBundle.Store(&wafBundleState{bundle: embeddedWAFBundle(), source: "embedded"})
		e.invalidatePolicyCache()
		return nil
	}
	_, keys, _ := e.wafSource()
	path := filepath.Join(e.db.DataDir(), wafBundleCacheFile)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			e.wafBundle.Store(&wafBundleState{bundle: embeddedWAFBundle(), source: "embedded"})
			e.invalidatePolicyCache()
			return nil
		}
		e.setWAFBundleFailure(err)
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxWAFBundleBytes {
		e.setWAFBundleFailure(errWAFBundleLimit)
		return errWAFBundleLimit
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		e.setWAFBundleFailure(err)
		return err
	}
	bundle, err := ParseSignedWAFBundle(raw, keys)
	if err != nil {
		e.setWAFBundleFailure(err)
		return err
	}
	if err := e.validateCandidateWAFBundle(bundle); err != nil {
		e.setWAFBundleFailure(err)
		return err
	}
	e.wafBundle.Store(&wafBundleState{
		bundle:    bundle,
		source:    "cached",
		updatedAt: info.ModTime().Unix(),
	})
	e.invalidatePolicyCache()
	return nil
}

func (e *Engine) invalidatePolicyCache() {
	e.mu.Lock()
	e.cache = map[string]*policy{}
	e.mu.Unlock()
}

func (e *Engine) wafBundleDue(now time.Time) bool {
	info, err := os.Stat(filepath.Join(e.db.DataDir(), wafBundleCacheFile))
	if err != nil || !info.Mode().IsRegular() {
		return true
	}
	return now.Sub(info.ModTime()) >= wafBundleRefreshInterval
}

// RunWAFRefresh performs an initial automatic download when a remote WAF
// bundle URL is configured and the cache is missing or stale, then checks
// periodically while the launcher is running. When remote refresh is disabled,
// zero outbound requests are made.
func (e *Engine) RunWAFRefresh(ctx context.Context) {
	if sourceURL, _, _ := e.wafSource(); sourceURL == "" {
		<-ctx.Done()
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := wafBundleCheckInterval
		if e.wafBundleDue(time.Now()) {
			err := e.RefreshWAFBundle(ctx, "scheduler")
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				next = wafBundleRetryInterval
			}
		}
		timer.Reset(next)
	}
}

// RefreshWAFBundle downloads, verifies, and atomically caches the configured
// signed WAF rule bundle, then invalidates compiled policy caches. When no
// remote URL is configured, it reloads and verifies any local cached bundle or
// keeps the embedded baseline active.
func (e *Engine) RefreshWAFBundle(ctx context.Context, actor string) error {
	e.wafRefresh.Lock()
	defer e.wafRefresh.Unlock()
	sourceURL, keys, transport := e.wafSource()
	if sourceURL == "" {
		if err := e.loadWAFBundle(); err != nil {
			_ = e.db.RecordOutcome(actor, "traffic.waf-refresh", "launcher", stateOutcomeFailure())
			return err
		}
		return e.db.Record(actor, "traffic.waf-reload", "launcher")
	}
	refreshCtx, cancel := context.WithTimeout(ctx, wafBundleDownloadTimeout)
	defer cancel()
	client := &http.Client{
		Transport: transport,
		Timeout:   wafBundleDownloadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	raw, err := downloadWAFBundle(refreshCtx, client, sourceURL)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		e.setWAFBundleFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.waf-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	bundle, err := ParseSignedWAFBundle(raw, keys)
	if err != nil {
		e.setWAFBundleFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.waf-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	if err := e.validateCandidateWAFBundle(bundle); err != nil {
		e.setWAFBundleFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.waf-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	updatedAt, err := writeWAFBundleCache(e.db.DataDir(), raw)
	if err != nil {
		e.setWAFBundleFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.waf-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	e.wafBundle.Store(&wafBundleState{
		bundle:    bundle,
		source:    "cached",
		updatedAt: updatedAt,
	})
	e.invalidatePolicyCache()
	return e.db.Record(actor, "traffic.waf-refresh", "launcher")
}

func stateOutcomeFailure() string {
	return state.OutcomeFailure
}

func downloadWAFBundle(ctx context.Context, client *http.Client, sourceURL string) ([]byte, error) {
	if err := validateWAFBundleURL(sourceURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, ErrWAFBundleURL
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "neosco-launcher")
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, errWAFBundleDownload
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w (HTTP %d)", errWAFBundleDownload, res.StatusCode)
	}
	if res.ContentLength > maxWAFBundleBytes {
		return nil, errWAFBundleLimit
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxWAFBundleBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errWAFBundleDownload
	}
	if len(raw) > maxWAFBundleBytes {
		return nil, errWAFBundleLimit
	}
	return raw, nil
}

func writeWAFBundleCache(dir string, raw []byte) (int64, error) {
	f, err := os.CreateTemp(dir, ".waf-rules-*.json")
	if err != nil {
		return 0, err
	}
	temp := f.Name()
	installed := false
	defer func() {
		if !installed {
			_ = os.Remove(temp)
		}
	}()
	_, writeErr := f.Write(raw)
	if writeErr == nil && runtime.GOOS != "windows" {
		writeErr = f.Chmod(0600)
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return 0, errors.Join(writeErr, closeErr)
	}
	target := filepath.Join(dir, wafBundleCacheFile)
	if runtime.GOOS == "windows" {
		for attempt := range 5 {
			if err = os.Rename(temp, target); err == nil {
				break
			}
			_ = os.Remove(target)
			if err = os.Rename(temp, target); err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 40 * time.Millisecond)
		}
		if err != nil {
			return 0, err
		}
	} else if err = os.Rename(temp, target); err != nil {
		return 0, err
	}
	installed = true
	if runtime.GOOS != "windows" {
		if directory, err := os.Open(dir); err == nil {
			_ = errors.Join(directory.Sync(), directory.Close())
		}
	}
	return time.Now().Unix(), nil
}

func (e *Engine) WAFStatus() WAFBundleStatus {
	sourceURL, _, _ := e.wafSource()
	if st := e.wafBundle.Load(); st != nil && st.bundle != nil {
		return WAFBundleStatus{
			Version:     st.bundle.version,
			Source:      st.source,
			Rules:       len(st.bundle.rules),
			Categories:  slices.Clone(st.bundle.categoryIDs),
			UpdatedAt:   st.updatedAt,
			PublishedAt: st.bundle.publishedAt,
			RemoteURL:   sourceURL,
			Failed:      st.failed,
			Error:       st.lastError,
		}
	}
	b := embeddedWAFBundle()
	return WAFBundleStatus{
		Version:     b.version,
		Source:      "embedded",
		Rules:       len(b.rules),
		Categories:  slices.Clone(b.categoryIDs),
		PublishedAt: b.publishedAt,
		RemoteURL:   sourceURL,
	}
}

func (e *Engine) WAFCategories() []WAFCategory {
	return slices.Clone(e.activeWAFBundle().categories)
}
