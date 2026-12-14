package traffic

import (
	"bufio"
	"errors"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

func (p *policy) permits(verb, route string) bool {
	if matches(p.paths, verb, route) || len(p.allowedPaths) > 0 && !matches(p.allowedPaths, verb, route) {
		return false
	}
	// Match normalized duplicate separators as well, without changing the URL
	// the application receives or removing a meaningful trailing slash.
	if strings.Contains(route, "//") {
		clean := path.Clean(route)
		if clean != "/" && strings.HasSuffix(route, "/") {
			clean += "/"
		}
		return !matches(p.paths, verb, clean) && (len(p.allowedPaths) == 0 || matches(p.allowedPaths, verb, clean))
	}
	return true
}

func countryCode(code string) bool {
	if len(code) != 2 || code != strings.ToUpper(code) {
		return false
	}
	r, err := language.ParseRegion(code)
	return err == nil && r.IsCountry() && r.String() == code
}

type countryTable struct {
	networks map[netip.Prefix]string
	widths   []int
	failed   bool
}
type CountryStatus struct {
	Networks int  `json:"networks"`
	Failed   bool `json:"failed"`
}
type countries struct{ current atomic.Pointer[countryTable] }

var errCountryData = errors.New("invalid local country data")

// Load an operator-provided, unquoted network,country CSV. The map is
// immutable after publication, so readers never observe a partial reload.
func loadCountries(dir string) (*countryTable, error) {
	const maxSize = 64 << 20
	name := filepath.Join(dir, "geoip.csv")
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
	table := &countryTable{networks: map[netip.Prefix]string{}}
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
		table = &countryTable{failed: !os.IsNotExist(err)}
		if old := e.countries.current.Load(); old != nil && len(old.networks) != 0 {
			table.networks, table.widths, table.failed = old.networks, old.widths, true
		}
	}
	e.countries.current.Store(table)
}
func (e *Engine) ReloadCountries(actor string) error {
	e.edit.Lock()
	defer e.edit.Unlock()
	if err := e.db.Record(actor, "traffic.country-reload", "launcher"); err != nil {
		return err
	}
	e.loadCountries()
	return nil
}
func (e *Engine) CountryStatus() CountryStatus {
	if table := e.countries.current.Load(); table != nil {
		return CountryStatus{len(table.networks), table.failed}
	}
	return CountryStatus{}
}
func (e *Engine) countryDecision(p *policy, ip netip.Addr, decision string) (string, string) {
	if decision != "allowed" || len(p.AllowCountries)+len(p.DenyCountries) == 0 {
		return decision, ""
	}
	table := e.countries.current.Load()
	if table == nil || len(table.networks) == 0 {
		return decision, "Country check skipped. No usable local data."
	}
	code := ""
	for _, bits := range table.widths {
		if bits > ip.BitLen() {
			continue
		}
		if code = table.networks[netip.PrefixFrom(ip, bits).Masked()]; code != "" {
			break
		}
	}
	if slices.Contains(p.DenyCountries, code) || len(p.AllowCountries) > 0 && !slices.Contains(p.AllowCountries, code) {
		decision = "country restriction"
	}
	if code == "" {
		return decision, "Address not mapped in local country data."
	}
	return decision, "Local country match · " + code
}
