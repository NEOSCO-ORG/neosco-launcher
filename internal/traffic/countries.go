package traffic

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const (
	// CountryAttribution is stored in the generated cache and shown in the
	// console wherever country data is displayed.
	CountryAttribution    = "Powered by IPDENY.COM IP database."
	CountryAttributionURL = "https://www.ipdeny.com/"

	countrySourceIPv4 = "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"
	countrySourceIPv6 = "https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz"

	countryRefreshInterval       = 24 * time.Hour
	countryCheckInterval         = time.Hour
	countryRetryInterval         = 15 * time.Minute
	countryDownloadTimeout       = 15 * time.Second
	maxCountryArchiveCompressed  = 8 << 20
	maxCountryArchiveExpanded    = 32 << 20
	maxCountryZoneFile           = 8 << 20
	maxCountryZoneFiles          = 512
	maxCountryNetworks           = 1_000_000
	countryCacheHeaderMarkerLine = "# Automatically refreshed; local edits are replaced."
)

var (
	ErrCountrySource   = errors.New("country data source must be an HTTPS URL ending in .tar.gz without credentials, query or fragment")
	errCountryData     = errors.New("invalid local country data")
	errCountryDownload = errors.New("country data source is unreachable")
	errCountryArchive  = errors.New("downloaded country data archive is invalid")
	errCountryLimit    = errors.New("country data archive exceeds size limits")
	zoneName           = regexp.MustCompile(`^[A-Za-z]{2}\.zone$`)
)

// DefaultCountrySources returns the public IPv4 and IPv6 country block archives.
func DefaultCountrySources() []string {
	return []string{countrySourceIPv4, countrySourceIPv6}
}

// ParseCountrySources parses an optional comma or whitespace separated source
// list. Empty selects the default IPDeny archives and "off" disables automatic
// downloads so an operator can manage geoip.csv locally.
func ParseCountrySources(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultCountrySources(), nil
	}
	if strings.EqualFold(raw, "off") {
		return nil, nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 || len(fields) > 8 {
		return nil, ErrCountrySource
	}
	for _, field := range fields {
		if err := validateCountrySource(field); err != nil {
			return nil, err
		}
	}
	return fields[:len(fields):len(fields)], nil
}

func validateCountrySource(raw string) error {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\\r\n\t ") {
		return ErrCountrySource
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || !strings.HasSuffix(strings.ToLower(u.Path), ".tar.gz") {
		return ErrCountrySource
	}
	return nil
}

// ConfigureCountrySources sets where automatic and manual country refreshes
// download their archives from. An empty list disables downloads and leaves
// local reload behavior available.
func (e *Engine) ConfigureCountrySources(sources []string, transport http.RoundTripper) error {
	for _, source := range sources {
		if err := validateCountrySource(source); err != nil {
			return err
		}
	}
	e.sourceMu.Lock()
	e.countrySources = append([]string(nil), sources...)
	e.countryTransport = transport
	e.sourceMu.Unlock()
	return nil
}

func (e *Engine) countrySource() ([]string, http.RoundTripper) {
	e.sourceMu.RLock()
	defer e.sourceMu.RUnlock()
	return append([]string(nil), e.countrySources...), e.countryTransport
}

type countryStats struct {
	has4, has6 bool
}

type cappedReader struct {
	r        io.Reader
	n, limit int64
	exceeded bool
}

func (c *cappedReader) Read(p []byte) (int, error) {
	remaining := c.limit + 1 - c.n
	if remaining <= 0 {
		c.exceeded = true
		return 0, errCountryLimit
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		c.exceeded = true
		return 0, errCountryLimit
	}
	return n, err
}

func countryFailureMessage(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "Country data download timed out."
	case errors.Is(err, context.Canceled):
		return "Country data download was cancelled."
	case errors.Is(err, errCountryDownload), errors.Is(err, errCountryArchive), errors.Is(err, errCountryLimit), errors.Is(err, ErrCountrySource), errors.Is(err, errCountryData):
		return err.Error()
	default:
		return "Could not update country data. Check outbound HTTPS access and try again."
	}
}

func (e *Engine) setCountryFailure(err error) {
	next := &countryTable{failed: true, lastError: countryFailureMessage(err)}
	if old := e.countries.current.Load(); old != nil {
		next.networks = old.networks
		next.widths = old.widths
		next.updatedAt = old.updatedAt
	}
	e.countries.current.Store(next)
}

func (e *Engine) countryDataDue(now time.Time) bool {
	info, err := os.Stat(filepath.Join(e.db.DataDir(), "geoip.csv"))
	if err != nil || !info.Mode().IsRegular() {
		return true
	}
	return now.Sub(info.ModTime()) >= countryRefreshInterval
}

// RunCountryRefresh performs an initial automatic download when the cache is
// missing or stale and then checks periodically while the launcher is running.
func (e *Engine) RunCountryRefresh(ctx context.Context) {
	if sources, _ := e.countrySource(); len(sources) == 0 {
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
		next := countryCheckInterval
		if e.countryDataDue(time.Now()) {
			err := e.RefreshCountries(ctx, "scheduler")
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				next = countryRetryInterval
			}
		}
		timer.Reset(next)
	}
}

// RefreshCountries downloads and validates the configured country archives,
// writes the cache atomically and publishes the new snapshot. Concurrent manual
// and scheduled refreshes are serialized.
func (e *Engine) RefreshCountries(ctx context.Context, actor string) error {
	e.countryRefresh.Lock()
	defer e.countryRefresh.Unlock()
	sources, transport := e.countrySource()
	if len(sources) == 0 {
		return e.reloadCountriesLocked(actor)
	}
	refreshCtx, cancel := context.WithTimeout(ctx, countryDownloadTimeout)
	defer cancel()
	client := &http.Client{
		Transport: transport,
		Timeout:   countryDownloadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	entries := map[netip.Prefix]string{}
	stats := countryStats{}
	for _, source := range sources {
		if err := downloadCountryArchive(refreshCtx, client, source, entries, &stats); err != nil {
			if errors.Is(err, context.Canceled) {
				return err
			}
			e.setCountryFailure(err)
			_ = e.db.RecordOutcome(actor, "traffic.country-refresh", "launcher", state.OutcomeFailure)
			return err
		}
	}
	if !stats.has4 || !stats.has6 || len(entries) == 0 {
		err := errCountryArchive
		e.setCountryFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.country-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	table, err := writeCountryCache(e.db.DataDir(), entries)
	if err != nil {
		e.setCountryFailure(err)
		_ = e.db.RecordOutcome(actor, "traffic.country-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	e.countries.current.Store(table)
	if err = e.db.Record(actor, "traffic.country-refresh", "launcher"); err != nil {
		return err
	}
	return nil
}

func downloadCountryArchive(ctx context.Context, client *http.Client, source string, entries map[netip.Prefix]string, stats *countryStats) error {
	if err := validateCountrySource(source); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return ErrCountrySource
	}
	req.Header.Set("Accept", "application/gzip, application/octet-stream;q=0.9")
	req.Header.Set("User-Agent", "neosco-launcher")
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errCountryDownload
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w (HTTP %d)", errCountryDownload, res.StatusCode)
	}
	if res.ContentLength > maxCountryArchiveCompressed {
		return errCountryLimit
	}
	compressed := &cappedReader{r: res.Body, limit: maxCountryArchiveCompressed}
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if compressed.exceeded {
			return errCountryLimit
		}
		return errCountryArchive
	}
	defer gz.Close()
	expanded := &cappedReader{r: gz, limit: maxCountryArchiveExpanded}
	tr := tar.NewReader(expanded)
	zones := 0
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if compressed.exceeded || expanded.exceeded || errors.Is(err, errCountryLimit) {
				return errCountryLimit
			}
			return errCountryArchive
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			continue
		}
		base := path.Base(header.Name)
		if !zoneName.MatchString(base) {
			continue
		}
		code := strings.ToUpper(base[:2])
		if !countryCode(code) {
			continue
		}
		zones++
		if zones > maxCountryZoneFiles || header.Size > maxCountryZoneFile {
			return errCountryLimit
		}
		scanner := bufio.NewScanner(tr)
		scanner.Buffer(make([]byte, 4096), 4096)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			prefix, err := netip.ParsePrefix(line)
			if err != nil || prefix.Addr().Zone() != "" || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
				return errCountryArchive
			}
			if prefix.Addr().Is4() {
				stats.has4 = true
			} else if prefix.Addr().Is6() {
				stats.has6 = true
			} else {
				return errCountryArchive
			}
			if existing, ok := entries[prefix]; ok {
				if existing != code {
					return errCountryArchive
				}
				continue
			}
			if len(entries) >= maxCountryNetworks {
				return errCountryLimit
			}
			entries[prefix] = code
		}
		if err := scanner.Err(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if expanded.exceeded || errors.Is(err, errCountryLimit) {
				return errCountryLimit
			}
			return errCountryArchive
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if compressed.exceeded || expanded.exceeded {
		return errCountryLimit
	}
	if zones == 0 {
		return errCountryArchive
	}
	return nil
}

func writeCountryCache(dir string, entries map[netip.Prefix]string) (*countryTable, error) {
	lines := make([]string, 0, len(entries))
	for prefix, code := range entries {
		lines = append(lines, prefix.String()+","+code)
	}
	sort.Strings(lines)
	f, err := os.CreateTemp(dir, ".geoip-*.csv")
	if err != nil {
		return nil, err
	}
	temp := f.Name()
	installed := false
	defer func() {
		if !installed {
			_ = os.Remove(temp)
		}
	}()
	w := bufio.NewWriterSize(f, 64<<10)
	_, writeErr := fmt.Fprintf(w, "# %s\n# Source: %s\n%s\nnetwork,country\n", CountryAttribution, CountryAttributionURL, countryCacheHeaderMarkerLine)
	if writeErr == nil {
		for _, line := range lines {
			if _, writeErr = w.WriteString(line + "\n"); writeErr != nil {
				break
			}
		}
	}
	if writeErr == nil {
		writeErr = w.Flush()
	}
	if writeErr == nil && runtime.GOOS != "windows" {
		writeErr = f.Chmod(0600)
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return nil, errors.Join(writeErr, closeErr)
	}
	table, err := loadCountryFile(temp)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(dir, "geoip.csv")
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
			return nil, err
		}
	} else if err = os.Rename(temp, target); err != nil {
		return nil, err
	}
	installed = true
	if runtime.GOOS != "windows" {
		if directory, err := os.Open(dir); err == nil {
			_ = errors.Join(directory.Sync(), directory.Close())
		}
	}
	table.updatedAt = time.Now().Unix()
	return table, nil
}
