package traffic

import (
	"bufio"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/text/language"
)

type pathMatcher struct {
	verb string
	test func(string) bool
}

func compilePaths(entries []string) ([]pathMatcher, error) {
	var result []pathMatcher
	for _, line := range entries {
		kind, expr, ok := strings.Cut(line, ":")
		if !ok || len(expr) == 0 || len(expr) > 256 {
			return nil, ErrPolicy
		}
		var m pathMatcher
		if verb, k, hasVerb := strings.Cut(kind, " "); hasVerb {
			if !method.MatchString(verb) {
				return nil, ErrPolicy
			}
			m.verb, kind = verb, k
		}
		switch kind {
		case "prefix":
			if expr[0] != '/' {
				return nil, ErrPolicy
			}
			m.test = func(v string) bool { return strings.HasPrefix(v, expr) }
		case "glob":
			if _, err := path.Match(expr, ""); err != nil || expr[0] != '/' {
				return nil, ErrPolicy
			}
			m.test = func(v string) bool { ok, _ := path.Match(expr, v); return ok }
		case "regex":
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, ErrPolicy
			}
			m.test = re.MatchString
		default:
			return nil, ErrPolicy
		}
		result = append(result, m)
	}
	return result, nil
}

func matches(rules []pathMatcher, verb, route string) bool {
	for _, r := range rules {
		if (r.verb == "" || r.verb == verb) && r.test(route) {
			return true
		}
	}
	return false
}

func (p *policy) pathRestriction(verb, route string) string {
	clean := route
	if strings.Contains(route, "//") {
		clean = path.Clean(route)
		if clean != "/" && strings.HasSuffix(route, "/") {
			clean += "/"
		}
	}
	if matches(p.paths, verb, route) || clean != route && matches(p.paths, verb, clean) {
		return "paths"
	}
	if len(p.allowedPaths) > 0 && (!matches(p.allowedPaths, verb, route) || clean != route && !matches(p.allowedPaths, verb, clean)) {
		return "allowedPaths"
	}
	return ""
}

func countryCode(code string) bool {
	if len(code) != 2 || code != strings.ToUpper(code) {
		return false
	}
	r, err := language.ParseRegion(code)
	return err == nil && r.IsCountry() && r.String() == code
}

// Derive selectable codes from the policy validator, independently of
// downloaded networks. A policy can be prepared before the first refresh.
var countryOptions = sync.OnceValue(func() []string {
	var codes []string
	for a := 'A'; a <= 'Z'; a++ {
		for b := 'A'; b <= 'Z'; b++ {
			code := string([]rune{a, b})
			if countryCode(code) {
				codes = append(codes, code)
			}
		}
	}
	return codes
})

type countryTable struct {
	networks  map[netip.Prefix]string
	widths    []int
	failed    bool
	updatedAt int64
	lastError string
}
type CountryStatus struct {
	Networks  int    `json:"networks"`
	Failed    bool   `json:"failed"`
	UpdatedAt int64  `json:"updatedAt,omitempty"`
	Error     string `json:"error,omitempty"`
}
type countries struct{ current atomic.Pointer[countryTable] }

// Load an operator-provided or downloaded unquoted network,country CSV. The
// map is immutable after publication, so readers never observe a partial
// reload.
func loadCountries(dir string) (*countryTable, error) {
	return loadCountryFile(filepath.Join(dir, "geoip.csv"))
}

func loadCountryFile(name string) (*countryTable, error) {
	const maxSize = 64 << 20
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil, errCountryData
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	table := &countryTable{networks: map[netip.Prefix]string{}, updatedAt: info.ModTime().Unix()}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 4096)
	total := 0
	first := true
	for scanner.Scan() {
		total += len(scanner.Bytes()) + 1
		if total > maxSize+1 {
			return nil, errCountryData
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if first && line == "network,country" {
			first = false
			continue
		}
		first = false
		raw, code, ok := strings.Cut(line, ",")
		if !ok || !seen[code] && !countryCode(code) {
			return nil, errCountryData
		}
		seen[code] = true
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix || table.networks[prefix] != "" || len(table.networks) >= 1000000 {
			return nil, errCountryData
		}
		if !slices.Contains(table.widths, prefix.Bits()) {
			table.widths = append(table.widths, prefix.Bits())
		}
		table.networks[prefix] = code
	}
	if scanner.Err() != nil || len(table.networks) == 0 {
		return nil, errCountryData
	}
	slices.Sort(table.widths)
	slices.Reverse(table.widths)
	return table, nil
}
func (e *Engine) loadCountries() {
	table, err := loadCountries(e.db.DataDir())
	if err != nil {
		next := &countryTable{failed: !os.IsNotExist(err)}
		if !os.IsNotExist(err) {
			next.lastError = countryFailureMessage(err)
		}
		if old := e.countries.current.Load(); old != nil && len(old.networks) != 0 {
			next.networks, next.widths, next.updatedAt = old.networks, old.widths, old.updatedAt
			next.failed = true
			if next.lastError == "" {
				next.lastError = "Country data file is unavailable."
			}
		}
		e.countries.current.Store(next)
		return
	}
	e.countries.current.Store(table)
}
func (e *Engine) ReloadCountries(actor string) error {
	e.countryRefresh.Lock()
	defer e.countryRefresh.Unlock()
	return e.reloadCountriesLocked(actor)
}

func (e *Engine) reloadCountriesLocked(actor string) error {
	if err := e.db.Record(actor, "traffic.country-reload", "launcher"); err != nil {
		return err
	}
	e.loadCountries()
	return nil
}
func (e *Engine) CountryStatus() CountryStatus {
	if table := e.countries.current.Load(); table != nil {
		return CountryStatus{Networks: len(table.networks), Failed: table.failed, UpdatedAt: table.updatedAt, Error: table.lastError}
	}
	return CountryStatus{}
}
func (e *Engine) countryForIP(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	table := e.countries.current.Load()
	if table == nil || len(table.networks) == 0 {
		return ""
	}
	for _, bits := range table.widths {
		if bits > ip.BitLen() {
			continue
		}
		if code := table.networks[netip.PrefixFrom(ip, bits).Masked()]; code != "" {
			return code
		}
	}
	return ""
}
func (e *Engine) lookupCountry(p *policy, ip netip.Addr) (string, string) {
	if len(p.AllowCountries)+len(p.DenyCountries) == 0 {
		return "", ""
	}
	table := e.countries.current.Load()
	if table == nil || len(table.networks) == 0 {
		return "", "Country check skipped. No usable local data."
	}
	code := e.countryForIP(ip)
	if code == "" {
		return "unmapped", "Address not mapped in local country data."
	}
	return code, "Local country match · " + code
}
