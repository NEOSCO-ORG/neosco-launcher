// Package traffic resolves and enforces public application policies.
package traffic

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/corazawaf/coraza/v3"
)

type Settings struct {
	WAFProfile           string            `json:"wafProfile"`
	Stages               []string          `json:"stages"`
	AlwaysAllow          []string          `json:"alwaysAllow"`
	BanExempt            []string          `json:"banExempt"`
	AllowedPaths         []string          `json:"allowedPaths"`
	AllowCountries       []string          `json:"allowCountries"`
	DenyCountries        []string          `json:"denyCountries"`
	PathLimits           []string          `json:"pathLimits"`
	RateRules            []RateRule        `json:"rateRules"`
	Bypass               []string          `json:"maintenanceBypass"`
	InFlight             int               `json:"inFlight"`
	HeaderBytes          int               `json:"headerBytes"`
	ReadSeconds          int               `json:"readSeconds"`
	BrowserHeaders       bool              `json:"browserHeaders"`
	ManageCORS           bool              `json:"manageCors"`
	Origins              []string          `json:"origins"`
	BanAfter             int               `json:"banAfter"`
	BanMinutes           int               `json:"banMinutes"`
	WAF                  string            `json:"waf"`
	ChallengeTTL         int               `json:"challengeTTL"`
	ChallengeDifficulty  int               `json:"challengeDifficulty"`
	ChallengeFallback    string            `json:"challengeFallback"`
	Threshold            int               `json:"threshold"`
	BodyInspectBytes     int               `json:"bodyInspectBytes"`
	BodyOverflow         string            `json:"bodyOverflow"`
	WAFParanoia          int               `json:"wafParanoia"`
	WAFCategories        []string          `json:"wafCategories"`
	WAFDisabledRules     []string          `json:"wafDisabledRules"`
	DisabledRules        []string          `json:"disabledRules"`
	Rules                []string          `json:"rules"`
	RuleOverrides        map[string]string `json:"ruleOverrides"`
	SecLangRules         []string          `json:"secLangRules"`
	Exclude              []string          `json:"exclude"`
	WAFExceptions        []WAFException    `json:"wafExceptions"`
	BotMode              string            `json:"botMode"`
	BotThreshold         int               `json:"botThreshold"`
	BotExclude           []string          `json:"botExclude"`
	VerifiedBots         []string          `json:"verifiedBots"`
	BotThrottlePerMinute int               `json:"botThrottlePerMinute"`
	BotBanAfter          int               `json:"botBanAfter"`
	BotReverseDNS        bool              `json:"botReverseDns"`
	Trusted              []string          `json:"trusted"`
	RequireProxy         bool              `json:"requireProxy"`
	Allow                []string          `json:"allow"`
	Deny                 []string          `json:"deny"`
	Methods              []string          `json:"methods"`
	Paths                []string          `json:"paths"`
	URLBytes             int               `json:"urlBytes"`
	BodyBytes            int64             `json:"bodyBytes"`
	PerMinute            int               `json:"perMinute"`
}
type Patch map[string]json.RawMessage
type Input struct {
	Action      string  `json:"action"`
	Environment string  `json:"environment"`
	App         string  `json:"app"`
	Settings    Patch   `json:"settings"`
	Revision    string  `json:"revision"`
	Sample      *Sample `json:"sample"`
}
type Sample struct {
	Address     string            `json:"address"`
	Forwarded   string            `json:"forwarded,omitempty"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	UserAgent   string            `json:"userAgent,omitempty"`
	Query       string            `json:"query,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Cookies     SampleCookies     `json:"cookies,omitempty"`
	ContentType string            `json:"contentType,omitempty"`
	Body        string            `json:"body,omitempty"`
}

type SimulationInput struct {
	Environment string  `json:"environment"`
	App         string  `json:"app"`
	Settings    Patch   `json:"settings,omitempty"`
	Sample      *Sample `json:"sample"`
	TraceAll    bool    `json:"traceAll,omitempty"`
}

type SampleResult struct {
	Decision     string  `json:"decision"`
	Stage        string  `json:"stage,omitempty"`
	Source       string  `json:"source,omitempty"`
	Reason       string  `json:"reason,omitempty"`
	Score        int     `json:"score,omitempty"`
	Threshold    int     `json:"threshold,omitempty"`
	Matches      []Match `json:"matches,omitempty"`
	CountryMatch string  `json:"countryMatch,omitempty"`
	MatchedLimit string  `json:"matchedLimit,omitempty"`
}

type StageTrace struct {
	Stage        string  `json:"stage"`
	Kind         string  `json:"kind"`
	Outcome      string  `json:"outcome"`
	Source       string  `json:"source,omitempty"`
	Reason       string  `json:"reason,omitempty"`
	Detail       string  `json:"detail,omitempty"`
	Limit        int     `json:"limit,omitempty"`
	Remaining    int     `json:"remaining,omitempty"`
	ResetSeconds int64   `json:"resetSeconds,omitempty"`
	Score        int     `json:"score,omitempty"`
	Threshold    int     `json:"threshold,omitempty"`
	Matches      []Match `json:"matches,omitempty"`
}

type SimulationReport struct {
	Result SampleResult `json:"result"`
	Stages []StageTrace `json:"stages"`
}
type View struct {
	CRSRules       []CRSRule       `json:"crsRules,omitempty"`
	CRSVersion     string          `json:"crsVersion"`
	CountryOptions []string        `json:"countryOptions"`
	Country        CountryStatus   `json:"country"`
	WAFBundle      WAFBundleStatus `json:"wafBundle"`
	WAFCategories  []WAFCategory   `json:"wafCategories"`
	CountryMatch   string          `json:"countryMatch,omitempty"`
	BotOptions     []string        `json:"botOptions"`
	BotFeed        BotFeedStatus   `json:"botFeed"`
	BotMatch       string          `json:"botMatch,omitempty"`
	MatchedLimit   string          `json:"matchedLimit,omitempty"`
	CuratedRules   []CuratedRule   `json:"curatedRules"`
	SampleMatches  []Match         `json:"sampleMatches,omitempty"`
	SampleScore    int             `json:"sampleScore,omitempty"`
	Settings       Patch           `json:"settings"`
	Inherited      Settings        `json:"inherited"`
	Effective      Settings        `json:"effective"`
	Revision       string          `json:"revision"`
	Warning        string          `json:"warning"`
	Invalid        bool            `json:"invalid"`
	Decision       string          `json:"decision"`
	Matches        []Match         `json:"matches,omitempty"`
	Score          int             `json:"score,omitempty"`
	Routes         []state.Route   `json:"routes"`
}

type Engine struct {
	countries        countries
	countryRefresh   sync.Mutex
	wafBundle        atomic.Pointer[wafBundleState]
	wafRefresh       sync.Mutex
	sourceMu         sync.RWMutex
	countrySources   []string
	countryTransport http.RoundTripper
	bots             botsStore
	botRefresh       sync.Mutex
	botSourceMu      sync.RWMutex
	botSources       []BotSource
	botTransport     http.RoundTripper
	botRDNS          botRDNSCache
	botChallenge     botChallengeState
	wafSourceURL     string
	wafPublicKeys    []ed25519.PublicKey
	wafTransport     http.RoundTripper
	Pages            Pages
	concurrent       concurrency
	bans             bans
	acks             acknowledgments
	history          history
	edit             sync.Mutex
	mu               sync.RWMutex
	db               *state.Store
	layers           map[string]string
	cache            policyCache
	rates            limiter
	challenge        challengeManager
	challengeOnce    sync.Once
	challengeKey     [32]byte
}
type policy struct {
	managed      coraza.WAF
	origins      map[string]string
	exempt       []netip.Prefix
	banExempt    []netip.Prefix
	limits       []pathLimit
	rateRules    []compiledRateRule
	rules        []rule
	exceptions   []wafException
	pathExcludes map[string]struct{}
	ruleExcludes map[string]map[string]struct{}
	waf          coraza.WAF
	Settings
	Invalid                      bool
	trusted, allow, deny, bypass []netip.Prefix
	paths                        []pathMatcher
	allowedPaths                 []pathMatcher
	rateScope                    string
}

var ErrRevision = errors.New("policy changed, inspect it again")
var ErrPolicy = errors.New("check the address ranges, country codes, methods, path rules and limits")
var method = regexp.MustCompile(`^[A-Z]{1,20}$`)

const defaultBodyBytes int64 = 10 << 20

func defaults() Settings {
	return Settings{
		Stages:               slices.Clone(stages),
		AlwaysAllow:          []string{},
		BanExempt:            []string{},
		AllowedPaths:         []string{},
		AllowCountries:       []string{},
		DenyCountries:        []string{},
		PathLimits:           []string{},
		RateRules:            []RateRule{},
		Bypass:               []string{},
		HeaderBytes:          32768,
		ReadSeconds:          120,
		Origins:              []string{},
		BanMinutes:           5,
		WAF:                  "detect",
		WAFProfile:           "curated",
		ChallengeTTL:         15,
		ChallengeDifficulty:  16,
		ChallengeFallback:    "detect",
		Threshold:            5,
		BodyInspectBytes:     defaultBodyInspectBytes,
		BodyOverflow:         "detect",
		WAFParanoia:          1,
		WAFCategories:        defaultWAFCategories(),
		WAFDisabledRules:     []string{},
		DisabledRules:        []string{},
		Rules:                []string{},
		RuleOverrides:        map[string]string{},
		SecLangRules:         []string{},
		Exclude:              []string{},
		WAFExceptions:        []WAFException{},
		BotMode:              "detect",
		BotThreshold:         50,
		BotExclude:           []string{},
		VerifiedBots:         []string{"googlebot", "bingbot"},
		BotThrottlePerMinute: 10,
		BotBanAfter:          0,
		BotReverseDNS:        false,
		Trusted:              []string{},
		Allow:                []string{},
		Deny:                 []string{},
		Methods:              []string{},
		Paths:                []string{},
		URLBytes:             8192,
		BodyBytes:            defaultBodyBytes,
	}
}
func defaultsWithBundle(b *wafBundle) Settings {
	s := defaults()
	s.WAFCategories = defaultWAFCategoriesForBundle(b)
	return s
}

func New(db *state.Store) (*Engine, error) {
	layers, err := db.Policies()
	if err != nil {
		return nil, err
	}
	e := &Engine{
		db:     db,
		layers: layers,
		cache:  policyCache{},
		bans:   newBans(),
		acks:   acknowledgments{entries: map[ackKey]state.Acknowledgment{}},
	}
	e.history.wafBundle = &e.wafBundle
	if err = e.Pages.load(db); err != nil {
		return nil, err
	}
	if err = e.loadAcknowledgments(); err != nil {
		return nil, err
	}
	e.loadCountries()
	e.loadBots()
	_ = e.loadWAFBundle()
	return e, e.loadBans(time.Now())
}
func scope(env, app string) string {
	if env == "" {
		return "*"
	}
	if app == "" {
		return env
	}
	return env + "/" + app
}
func prefixes(values []string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, err := netip.ParseAddr(s)
			if err != nil || addr.Zone() != "" {
				return nil, ErrPolicy
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4In6() || p != p.Masked() {
			return nil, ErrPolicy
		}
		result = append(result, p)
	}
	return result, nil
}
func compile(s Settings) (*policy, error) {
	return compileWithBundle(s, embeddedWAFBundle())
}

func compileWithBundle(s Settings, b *wafBundle) (*policy, error) {
	p := &policy{Settings: s}
	if !validOrder(s.Stages) {
		return nil, ErrPolicy
	}
	if err := p.compileLimits(); err != nil {
		return nil, err
	}
	if err := validateBrowser(s); err != nil {
		return nil, err
	}
	if err := p.compileWAF(b); err != nil {
		return nil, err
	}
	if err := p.compileBot(); err != nil {
		return nil, err
	}
	if s.BanAfter < 0 || s.BanAfter > 10000 || s.BanMinutes < 1 || s.BanMinutes > 1440 || s.URLBytes < 128 || s.URLBytes > 32768 || s.BodyBytes < 0 || s.BodyBytes > 1<<40 || s.PerMinute < 0 || s.PerMinute > 1000000 || s.RequireProxy && len(s.Trusted) == 0 {
		return nil, ErrPolicy
	}
	var err error
	if p.exempt, err = prefixes(s.AlwaysAllow); err != nil {
		return nil, err
	}
	if p.banExempt, err = prefixes(s.BanExempt); err != nil {
		return nil, err
	}
	if p.bypass, err = prefixes(s.Bypass); err != nil {
		return nil, err
	}
	if p.trusted, err = prefixes(s.Trusted); err != nil {
		return nil, err
	}
	if p.allow, err = prefixes(s.Allow); err != nil {
		return nil, err
	}
	if p.deny, err = prefixes(s.Deny); err != nil {
		return nil, err
	}
	for _, v := range s.Methods {
		if !method.MatchString(v) {
			return nil, ErrPolicy
		}
	}
	if p.paths, err = compilePaths(s.Paths); err != nil {
		return nil, err
	}
	if p.allowedPaths, err = compilePaths(s.AllowedPaths); err != nil {
		return nil, err
	}
	for _, list := range [][]string{s.AllowCountries, s.DenyCountries} {
		for _, code := range list {
			if !countryCode(code) {
				return nil, ErrPolicy
			}
		}
	}
	return p, nil
}

func merge(parent Settings, key, raw string) (Settings, Patch, error) {
	return mergeWithBundle(parent, key, raw, embeddedWAFBundle())
}

func mergeWithBundle(parent Settings, key, raw string, b *wafBundle) (Settings, Patch, error) {
	compiled, changes, err := compileLayer(parent, key, raw, b)
	if compiled == nil {
		return parent, changes, err
	}
	return compiled.Settings, changes, nil
}

// The set of accepted JSON fields is fixed for this binary.
var policyFields = sync.OnceValue(func() Patch {
	fields, _ := json.Marshal(Settings{})
	var known Patch
	json.Unmarshal(fields, &known)
	return known
})

// Empty layers inherit the last compiled policy without recompiling its rules.
func compileLayer(parent Settings, key, raw string, b *wafBundle) (*policy, Patch, error) {
	changes := Patch{}
	if raw == "" {
		return nil, changes, nil
	}
	if json.Unmarshal([]byte(raw), &changes) != nil || changes == nil {
		return nil, nil, ErrPolicy
	}
	known := policyFields()
	for k, v := range changes {
		if _, ok := known[k]; !ok || string(v) == "null" || key != "*" && (k == "trusted" || k == "requireProxy" || k == "alwaysAllow") {
			return nil, nil, ErrPolicy
		}
	}
	// Deep copy slices before decoding overrides so inherited data stays intact.
	var next Settings
	base, _ := json.Marshal(parent)
	json.Unmarshal(base, &next)
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&next) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, nil, ErrPolicy
	}
	next.Stages = normalizeStages(next.Stages)
	compiled, err := compileWithBundle(next, b)
	if err != nil {
		return nil, nil, err
	}
	return compiled, changes, nil
}
func resolve(layers map[string]string, env, app string) (*policy, View) {
	return resolveWithBundle(layers, env, app, embeddedWAFBundle())
}

func resolveWithBundle(layers map[string]string, env, app string, b *wafBundle) (*policy, View) {
	if b == nil {
		b = embeddedWAFBundle()
	}
	keys := []string{"*"}
	if env != "" {
		keys = append(keys, env)
	}
	if app != "" {
		keys = append(keys, scope(env, app))
	}
	v := View{CRSVersion: crsVersion, Effective: defaultsWithBundle(b), CuratedRules: curatedRuleMetadata(b)}
	rateScope := "*"
	origins := map[string]string{}
	hash := sha256.New()
	var p *policy
	for _, key := range keys {
		raw := layers[key]
		fmt.Fprintf(hash, "%s\x00%s\x00", key, raw)
		v.Inherited = v.Effective
		next, patch, err := compileLayer(v.Inherited, key, raw, b)
		if err != nil {
			v.Invalid = true
			patch = Patch{}
		} else if next != nil {
			p, v.Effective = next, next.Settings
		}
		v.Settings = patch
		for field := range patch {
			origins[field] = key
		}
		if patch["perMinute"] != nil {
			rateScope = key
		}
	}
	v.Revision = fmt.Sprintf("%x", hash.Sum(nil))
	if p == nil {
		p, _ = compileWithBundle(v.Effective, b)
	}
	p.origins = origins
	p.Invalid, p.rateScope = v.Invalid, rateScope
	if v.Invalid {
		v.Warning = "Invalid stored policy. Traffic is paused for affected routes until an administrator repairs that scope."
	} else if weaker(v.Inherited, v.Effective) {
		v.Warning = "Review differences from the inherited policy. This change may allow additional traffic."
	}
	return p, v
}
func weaker(old, next Settings) bool {
	if !slices.Equal(old.AlwaysAllow, next.AlwaysAllow) || !slices.Equal(old.Stages, next.Stages) {
		return true
	}
	for _, v := range next.BanExempt {
		if !slices.Contains(old.BanExempt, v) {
			return true
		}
	}
	if len(old.AllowedPaths) > 0 && !slices.Equal(old.AllowedPaths, next.AllowedPaths) || len(old.AllowCountries) > 0 && !slices.Equal(old.AllowCountries, next.AllowCountries) {
		return true
	}
	if !slices.Equal(old.Bypass, next.Bypass) || len(old.PathLimits) > 0 && !slices.Equal(old.PathLimits, next.PathLimits) || len(old.RateRules) > 0 && !slices.EqualFunc(old.RateRules, next.RateRules, rateRuleEqual) {
		return true
	}
	if old.BrowserHeaders && !next.BrowserHeaders || old.ManageCORS && !next.ManageCORS || !slices.Equal(old.Origins, next.Origins) || next.HeaderBytes > old.HeaderBytes || next.ReadSeconds > old.ReadSeconds || old.InFlight > 0 && (next.InFlight == 0 || next.InFlight > old.InFlight) {
		return true
	}
	if next.WAFProfile != old.WAFProfile || wafRank(next.WAF) < wafRank(old.WAF) || old.ChallengeFallback == "block" && next.ChallengeFallback != "block" || next.ChallengeTTL > old.ChallengeTTL || next.ChallengeDifficulty < old.ChallengeDifficulty || next.Threshold > old.Threshold || next.WAFParanoia < old.WAFParanoia || next.BodyInspectBytes < old.BodyInspectBytes || bodyOverflowRank(next.BodyOverflow) < bodyOverflowRank(old.BodyOverflow) || !slices.Equal(old.Exclude, next.Exclude) || !wafExceptionsEqual(old.WAFExceptions, next.WAFExceptions) || weakerRuleOverrides(old, next) || len(old.Rules) > 0 && !slices.Equal(old.Rules, next.Rules) || len(old.SecLangRules) > 0 && !slices.Equal(old.SecLangRules, next.SecLangRules) {
		return true
	}
	if botModeRank(next.BotMode) < botModeRank(old.BotMode) || next.BotThreshold > old.BotThreshold || next.BotThrottlePerMinute > old.BotThrottlePerMinute || old.BotBanAfter > 0 && (next.BotBanAfter == 0 || next.BotBanAfter > old.BotBanAfter) || !old.BotReverseDNS && next.BotReverseDNS {
		return true
	}
	for _, entry := range []struct{ a, b []string }{{next.BotExclude, old.BotExclude}, {next.VerifiedBots, old.VerifiedBots}} {
		for _, v := range entry.a {
			if !slices.Contains(entry.b, v) {
				return true
			}
		}
	}
	for _, cat := range old.WAFCategories {
		if !slices.Contains(next.WAFCategories, cat) {
			return true
		}
	}
	for _, id := range next.WAFDisabledRules {
		if !slices.Contains(old.WAFDisabledRules, id) {
			return true
		}
	}
	for _, id := range next.DisabledRules {
		if !slices.Contains(old.DisabledRules, id) {
			return true
		}
	}
	for _, directive := range next.SecLangRules {
		if !slices.Contains(old.SecLangRules, directive) && secLangWeakens(directive) {
			return true
		}
	}
	if old.RequireProxy && !next.RequireProxy || next.URLBytes > old.URLBytes || old.BodyBytes > 0 && (next.BodyBytes == 0 || next.BodyBytes > old.BodyBytes) || old.PerMinute > 0 && (next.PerMinute == 0 || next.PerMinute > old.PerMinute) {
		return true
	}
	for _, entry := range []struct{ a, b []string }{{old.DenyCountries, next.DenyCountries}, {old.Deny, next.Deny}, {old.Paths, next.Paths}, {next.Trusted, old.Trusted}} {
		for _, v := range entry.a {
			if !slices.Contains(entry.b, v) {
				return true
			}
		}
	}
	return len(old.Allow) > 0 && !slices.Equal(old.Allow, next.Allow) || len(old.Methods) > 0 && !slices.Equal(old.Methods, next.Methods)
}

// ValidateTransfer checks inherited rules and templates before any state is written.
func (e *Engine) ValidateTransfer(p state.Portable) error {
	e.mu.RLock()
	layers := map[string]string{"*": e.layers["*"]}
	e.mu.RUnlock()
	for _, entry := range p.Overrides {
		layers[scope(p.Key, entry.App)] = string(entry.Policy)
		for status, page := range entry.Pages {
			if messages[status] == "" || page.Intercept && entry.App == "" {
				return ErrPage
			}
			if page.Template != "" {
				if _, err := render(page.Template, status, false); err != nil {
					return err
				}
			}
		}
	}
	bundle := e.activeWAFBundle()
	for _, entry := range p.Overrides {
		if _, view := resolveWithBundle(layers, p.Key, entry.App, bundle); view.Invalid {
			return ErrPolicy
		}
	}
	return nil
}

// Reload refreshes stored policies, error pages and active bans after
// launcher-owned scopes are removed or restored.
func (e *Engine) Reload() error {
	e.edit.Lock()
	defer e.edit.Unlock()
	layers, err := e.db.Policies()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.layers = layers
	e.cache = policyCache{}
	e.mu.Unlock()
	if err = e.Pages.load(e.db); err != nil {
		return err
	}
	if err = e.loadAcknowledgments(); err != nil {
		return err
	}
	return e.loadBans(time.Now())
}

func (p *policy) hasEnforcingRateRule() bool {
	for _, r := range p.rateRules {
		if r.action != "detect" {
			return true
		}
	}
	return false
}

// Each policy generation owns its lazy compilers. Policy edits, rollbacks
// and rule refreshes replace the cache. A late result can only be observed
// by requests that already selected that generation.
type policyCache map[string]func() *policy

func (e *Engine) lookup(env, app string) *policy {
	key := scope(env, app)
	e.mu.RLock()
	load := e.cache[key]
	e.mu.RUnlock()
	if load == nil {
		e.mu.Lock()
		load = e.cache[key]
		if load == nil {
			// Layers are immutable after publication. Compile outside the
			// engine lock so other applications can keep serving requests.
			layers, bundle := e.layers, e.activeWAFBundle()
			load = sync.OnceValue(func() *policy {
				p, _ := resolveWithBundle(layers, env, app, bundle)
				return p
			})
			e.cache[key] = load
		}
		e.mu.Unlock()
	}
	return load()
}

func (e *Engine) Edit(actor string, input Input) (View, error) {
	e.edit.Lock()
	defer e.edit.Unlock()
	key := scope(input.Environment, input.App)
	routes, err := e.db.Routes()
	if err != nil {
		return View{}, err
	}
	found := input.Environment == "" && input.App == ""
	affected := []state.Route{}
	for _, r := range routes {
		if input.Environment != "" && input.Environment != r.Environment || input.App != "" && input.App != r.App {
			continue
		}
		if r.Environment == input.Environment && r.App == input.App {
			found = true
		}
		affected = append(affected, r)
	}
	if !found {
		return View{}, state.ErrMissing
	}
	bundle := e.activeWAFBundle()
	p, v := resolveWithBundle(e.layers, input.Environment, input.App, bundle)
	previous := v
	if input.Action != "inspect" {
		if input.Action != "preview" && input.Action != "save" || input.Settings == nil {
			return View{}, ErrPolicy
		}
		if v.Revision != input.Revision {
			return View{}, ErrRevision
		}
		raw, err := json.Marshal(input.Settings)
		if err != nil {
			return View{}, ErrPolicy
		}
		if _, _, err = mergeWithBundle(v.Inherited, key, string(raw), bundle); err != nil {
			return View{}, err
		}
		next := maps.Clone(e.layers)
		next[key] = string(raw)
		if len(input.Settings) == 0 {
			delete(next, key)
		}
		p, v = resolveWithBundle(next, input.Environment, input.App, bundle)
		if input.Action == "save" {
			if err = e.db.SavePolicy(actor, key, string(raw)); err != nil {
				return View{}, err
			}
			e.mu.Lock()
			e.layers, e.cache = next, policyCache{}
			e.mu.Unlock()
		} else {
			v.Revision = previous.Revision
			if weaker(previous.Effective, v.Effective) {
				v.Warning = "This edit may allow traffic that the current policy restricts."
			}
		}
	}
	v.Routes = affected
	v.Country = e.CountryStatus()
	v.CountryOptions = countryOptions()
	v.BotFeed = e.BotFeedStatus()
	v.BotOptions = botOptions()
	v.CRSRules = managedCatalog()
	v.WAFBundle = e.WAFStatus()
	v.WAFCategories = e.WAFCategories()
	if sample := input.Sample; sample != nil {
		samplePath, sampleQuery := splitSampleTarget(sample.Path, sample.Query)
		if rule := p.matchLimit(samplePath); rule.limit > 0 {
			v.MatchedLimit = fmt.Sprintf("%s · %d requests per minute per address on each application", rule.prefix, rule.limit)
		} else if matched := p.matchRateRules(sample.Method, sample.Path); len(matched) > 0 {
			r := matched[0]
			v.MatchedLimit = fmt.Sprintf("%s · %d per %ds (burst %d, %s)", r.pathPrefix, r.limit, r.windowSeconds, r.burst, r.action)
		}
		urlSize := len(samplePath)
		if sampleQuery != "" {
			urlSize += 1 + len(sampleQuery)
		}
		ip, decision := p.fixed(sample.Address, sample.Forwarded, urlSize, int64(len(sample.Body)))
		v.Decision = decision
		if decision == "allowed" {
			ev := Event{Environment: input.Environment, App: input.App}
			eval := evaluation{ip: ip, method: sample.Method, path: samplePath, query: sampleQuery, body: sample.Body, userAgent: sample.UserAgent, event: &ev, sample: sample}
			v.Decision = e.evaluate(p, &eval)
			v.CountryMatch = eval.country
			v.BotMatch = eval.botMatch
			v.SampleMatches = ev.Matches
			v.SampleScore = ev.Score
			v.Matches = ev.Matches
			v.Score = ev.Score
			if v.Decision == "WAF challenge" {
				v.Decision = "challenged"
			} else if v.Decision == "allowed" && ev.Threshold > 0 && ev.Score >= ev.Threshold {
				if ev.Stage == "bot" {
					v.Decision = "allowed with bot detection"
				} else {
					v.Decision = "allowed with WAF detection"
				}
			}
			if ev.Stage == "exception" {
				v.Decision = ev.Reason
			} else if len(ev.Exceptions) > 0 && (v.Decision == "allowed" || v.Decision == "allowed with WAF detection") {
				v.Decision += " (WAF exception: " + strings.Join(ev.Exceptions, ", ") + ")"
			}
		}
	}
	return v, nil
}
