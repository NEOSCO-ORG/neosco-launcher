package traffic

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"golang.org/x/sync/singleflight"
)

const (
	botRefreshInterval       = 24 * time.Hour
	botCheckInterval         = time.Hour
	botRetryInterval         = 15 * time.Minute
	botDownloadTimeout       = 15 * time.Second
	maxBotFeedRedirects      = 3
	maxBotFeedBytes          = 4 << 20
	maxBotNetworks           = 250_000
	botCacheHeaderMarkerLine = "# Automatically refreshed; local edits are replaced."
	botRDNSTimeout           = 500 * time.Millisecond
	botRDNSCacheTTL          = 15 * time.Minute
	botRDNSNegativeTTL       = 5 * time.Minute
	maxBotRDNSCache          = 4096
	maxBotRDNSPositiveCache  = maxBotRDNSCache / 2
	maxBotRDNSNegativeCache  = maxBotRDNSCache / 2
	maxBotRDNSConcurrent     = 32
	maxBotRDNSPTRChecks      = 4
)

var (
	ErrBotSource   = errors.New("verified-bot feed source must be class=https://... without credentials, query or fragment")
	errBotData     = errors.New("invalid local verified-bot data")
	errBotDownload = errors.New("verified-bot feed source is unreachable")
	errBotFormat   = errors.New("downloaded verified-bot feed is invalid")
	errBotLimit    = errors.New("verified-bot feed exceeds size limits")
	errBotRDNSBusy = errors.New("bot rdns concurrency limit reached")
)

type botClassSpec struct {
	id           string
	defaultURL   string
	uaTokens     []string
	rdnsSuffixes []string
}

var botClasses = []botClassSpec{
	{
		id:           "googlebot",
		defaultURL:   "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
		uaTokens:     []string{"googlebot", "google-inspectiontool", "googleother"},
		rdnsSuffixes: []string{".googlebot.com", ".google.com"},
	},
	{
		id:           "bingbot",
		defaultURL:   "https://www.bing.com/toolbox/bingbot.json",
		uaTokens:     []string{"bingbot", "msnbot", "adidxbot"},
		rdnsSuffixes: []string{".search.msn.com"},
	},
	{
		id:           "applebot",
		defaultURL:   "https://search.developer.apple.com/applebot.json",
		uaTokens:     []string{"applebot"},
		rdnsSuffixes: []string{".applebot.apple.com"},
	},
	{
		id:           "duckduckbot",
		uaTokens:     []string{"duckduckbot"},
		rdnsSuffixes: []string{".duckduckgo.com"},
	},
	{
		id:         "uptimerobot",
		defaultURL: "https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt",
		uaTokens:   []string{"uptimerobot"},
	},
}

// BotSource configures a verified-bot crawler CIDR feed.
type BotSource struct {
	Class string
	URL   string
}

func botOptions() []string {
	out := make([]string, len(botClasses))
	for i, c := range botClasses {
		out[i] = c.id
	}
	return out
}

func validBotClass(id string) bool {
	for _, c := range botClasses {
		if c.id == id {
			return true
		}
	}
	return false
}

func botClassByID(id string) (botClassSpec, bool) {
	for _, c := range botClasses {
		if c.id == id {
			return c, true
		}
	}
	return botClassSpec{}, false
}

// DefaultBotSources returns the built-in published verified-bot CIDR feeds.
func DefaultBotSources() []BotSource {
	var out []BotSource
	for _, c := range botClasses {
		if c.defaultURL != "" {
			out = append(out, BotSource{Class: c.id, URL: c.defaultURL})
		}
	}
	return out
}

// ParseBotSources parses an optional comma or whitespace separated list of
// class=https://... feed overrides. Empty selects the default feeds and "off"
// disables automatic downloads.
func ParseBotSources(raw string) ([]BotSource, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultBotSources(), nil
	}
	if strings.EqualFold(raw, "off") {
		return nil, nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 || len(fields) > 16 {
		return nil, ErrBotSource
	}
	out := make([]BotSource, 0, len(fields))
	for _, field := range fields {
		cls, rawURL, ok := strings.Cut(field, "=")
		cls = strings.ToLower(strings.TrimSpace(cls))
		rawURL = strings.TrimSpace(rawURL)
		if !ok || !validBotClass(cls) || validateBotSourceURL(rawURL) != nil {
			return nil, ErrBotSource
		}
		out = append(out, BotSource{Class: cls, URL: rawURL})
	}
	return out, nil
}

func validateBotSourceURL(raw string) error {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\\r\n\t ") {
		return ErrBotSource
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return ErrBotSource
	}
	return nil
}

// ConfigureBotSources sets where automatic and manual verified-bot refreshes
// download their CIDR feeds from. An empty list disables downloads and leaves
// local reload behavior available.
func (e *Engine) ConfigureBotSources(sources []BotSource, transport http.RoundTripper) error {
	for _, src := range sources {
		if !validBotClass(src.Class) || validateBotSourceURL(src.URL) != nil {
			return ErrBotSource
		}
	}
	e.botSourceMu.Lock()
	e.botSources = append([]BotSource(nil), sources...)
	e.botTransport = transport
	e.botSourceMu.Unlock()
	return nil
}

func (e *Engine) botSource() ([]BotSource, http.RoundTripper) {
	e.botSourceMu.RLock()
	defer e.botSourceMu.RUnlock()
	return append([]BotSource(nil), e.botSources...), e.botTransport
}

type botTable struct {
	networks      map[netip.Prefix][]string
	widths        []int
	failed        bool
	updatedAt     int64
	lastError     string
	failedClasses map[string]string
}

type BotFeedStatus struct {
	Networks      int               `json:"networks"`
	Failed        bool              `json:"failed"`
	UpdatedAt     int64             `json:"updatedAt,omitempty"`
	Error         string            `json:"error,omitempty"`
	FailedClasses map[string]string `json:"failedClasses,omitempty"`
}

type botsStore struct{ current atomic.Pointer[botTable] }

type botRDNSNode struct {
	ip      netip.Addr
	class   string
	expires time.Time
	prev    *botRDNSNode
	next    *botRDNSNode
}

type botRDNSLRU struct {
	cap   int
	items map[netip.Addr]*botRDNSNode
	head  *botRDNSNode // most recently used
	tail  *botRDNSNode // least recently used
}

func (l *botRDNSLRU) pushFront(n *botRDNSNode) {
	n.prev = nil
	n.next = l.head
	if l.head != nil {
		l.head.prev = n
	} else {
		l.tail = n
	}
	l.head = n
}

func (l *botRDNSLRU) removeNode(n *botRDNSNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		l.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		l.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (l *botRDNSLRU) moveToFront(n *botRDNSNode) {
	if l.head == n {
		return
	}
	l.removeNode(n)
	l.pushFront(n)
}

func (l *botRDNSLRU) get(ip netip.Addr, now time.Time) (string, bool) {
	if len(l.items) == 0 {
		return "", false
	}
	n, ok := l.items[ip]
	if !ok {
		return "", false
	}
	if !n.expires.After(now) {
		l.removeNode(n)
		delete(l.items, ip)
		return "", false
	}
	l.moveToFront(n)
	return n.class, true
}

func (l *botRDNSLRU) delete(ip netip.Addr) {
	if len(l.items) == 0 {
		return
	}
	if n, ok := l.items[ip]; ok {
		l.removeNode(n)
		delete(l.items, ip)
	}
}

func (l *botRDNSLRU) put(ip netip.Addr, class string, expires, now time.Time, defaultCap int) {
	if l.cap <= 0 {
		l.cap = defaultCap
	}
	if l.items == nil {
		l.items = make(map[netip.Addr]*botRDNSNode)
	}
	if n, ok := l.items[ip]; ok {
		n.class = class
		n.expires = expires
		l.moveToFront(n)
		return
	}
	var reused *botRDNSNode
	for l.tail != nil && !l.tail.expires.After(now) {
		old := l.tail
		l.removeNode(old)
		delete(l.items, old.ip)
		reused = old
	}
	if len(l.items) >= l.cap && l.tail != nil {
		old := l.tail
		l.removeNode(old)
		delete(l.items, old.ip)
		reused = old
	}
	n := reused
	if n == nil {
		n = &botRDNSNode{}
	}
	n.ip = ip
	n.class = class
	n.expires = expires
	l.pushFront(n)
	l.items[ip] = n
}

type botResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type botRDNSCache struct {
	mu            sync.Mutex
	positive      botRDNSLRU
	negative      botRDNSLRU
	resolver      botResolver
	group         singleflight.Group
	semOnce       sync.Once
	sem           chan struct{}
	maxConcurrent int
}

func (c *botRDNSCache) semaphore() chan struct{} {
	c.semOnce.Do(func() {
		if c.sem == nil {
			limit := c.maxConcurrent
			if limit <= 0 {
				limit = maxBotRDNSConcurrent
			}
			c.sem = make(chan struct{}, limit)
		}
	})
	return c.sem
}

func (c *botRDNSCache) lookup(ip netip.Addr, now time.Time) (string, bool, botResolver) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cls, ok := c.positive.get(ip, now); ok {
		return cls, true, nil
	}
	if _, ok := c.negative.get(ip, now); ok {
		return "", true, nil
	}
	return "", false, c.resolver
}

func (c *botRDNSCache) store(ip netip.Addr, class string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if class != "" {
		c.negative.delete(ip)
		c.positive.put(ip, class, now.Add(botRDNSCacheTTL), now, maxBotRDNSPositiveCache)
		return
	}
	if _, ok := c.positive.get(ip, now); ok {
		return
	}
	c.negative.put(ip, "", now.Add(botRDNSNegativeTTL), now, maxBotRDNSNegativeCache)
}

func botFailureMessage(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "Verified-bot feed download timed out."
	case errors.Is(err, context.Canceled):
		return "Verified-bot feed download was cancelled."
	case errors.Is(err, errBotDownload), errors.Is(err, errBotFormat), errors.Is(err, errBotLimit), errors.Is(err, ErrBotSource), errors.Is(err, errBotData):
		return err.Error()
	default:
		return "Could not update verified-bot feeds. Check outbound HTTPS access and try again."
	}
}

func (e *Engine) setBotFailure(err error, failedClasses map[string]string) {
	next := &botTable{
		failed:        true,
		lastError:     botFailureMessage(err),
		failedClasses: maps.Clone(failedClasses),
	}
	if old := e.bots.current.Load(); old != nil {
		next.networks = old.networks
		next.widths = old.widths
		next.updatedAt = old.updatedAt
	}
	e.bots.current.Store(next)
}

func (e *Engine) botDataDue(now time.Time) bool {
	if e.db == nil {
		return false
	}
	if table := e.bots.current.Load(); table != nil && table.failed {
		return true
	}
	info, err := os.Stat(filepath.Join(e.db.DataDir(), "verified-bots.csv"))
	if err != nil || !info.Mode().IsRegular() {
		return true
	}
	return now.Sub(info.ModTime()) >= botRefreshInterval
}

// RunBotRefresh performs an initial automatic download when the verified-bot
// cache is missing or stale and then checks periodically while running.
func (e *Engine) RunBotRefresh(ctx context.Context) {
	if sources, _ := e.botSource(); len(sources) == 0 {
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
		next := botCheckInterval
		if e.botDataDue(time.Now()) {
			err := e.RefreshBots(ctx, "scheduler")
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				next = botRetryInterval
			}
		}
		timer.Reset(next)
	}
}

func botFeedCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxBotFeedRedirects {
		return errBotDownload
	}
	if err := validateBotSourceURL(req.URL.String()); err != nil {
		return err
	}
	return nil
}

func newBotFeedClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport:     transport,
		Timeout:       botDownloadTimeout,
		CheckRedirect: botFeedCheckRedirect,
	}
}

func mergeBotEntries(dst, src map[netip.Prefix][]string) error {
	for p, classes := range src {
		for _, cls := range classes {
			existing := dst[p]
			if slices.Contains(existing, cls) {
				continue
			}
			if len(existing) == 0 && len(dst) >= maxBotNetworks {
				return errBotLimit
			}
			dst[p] = append(existing, cls)
		}
	}
	return nil
}

// RefreshBots downloads and validates the configured verified-bot CIDR feeds,
// writes the cache atomically and publishes the new snapshot.
func (e *Engine) RefreshBots(ctx context.Context, actor string) error {
	e.botRefresh.Lock()
	defer e.botRefresh.Unlock()
	sources, transport := e.botSource()
	if len(sources) == 0 {
		return e.reloadBotsLocked(actor)
	}
	client := newBotFeedClient(transport)
	entries := map[netip.Prefix][]string{}
	failedClasses := map[string]string{}
	var firstErr error
	succeeded := 0
	for _, src := range sources {
		srcCtx, cancel := context.WithTimeout(ctx, botDownloadTimeout)
		srcEntries := map[netip.Prefix][]string{}
		err := downloadBotFeed(srcCtx, client, src, srcEntries)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failedClasses[src.Class] = botFailureMessage(err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err = mergeBotEntries(entries, srcEntries); err != nil {
			failedClasses[src.Class] = botFailureMessage(err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		delete(failedClasses, src.Class)
		succeeded++
	}
	if succeeded == 0 || len(entries) == 0 {
		if firstErr == nil {
			firstErr = errBotFormat
		}
		e.setBotFailure(firstErr, failedClasses)
		_ = e.db.RecordOutcome(actor, "traffic.bot-refresh", "launcher", state.OutcomeFailure)
		return firstErr
	}
	if len(failedClasses) > 0 {
		if old := e.bots.current.Load(); old != nil && len(old.networks) > 0 {
			for prefix, classes := range old.networks {
				for _, cls := range classes {
					if _, failed := failedClasses[cls]; !failed {
						continue
					}
					existing := entries[prefix]
					if slices.Contains(existing, cls) {
						continue
					}
					if len(existing) == 0 && len(entries) >= maxBotNetworks {
						break
					}
					entries[prefix] = append(existing, cls)
				}
			}
		}
	}
	table, err := writeBotCache(e.db.DataDir(), entries)
	if err != nil {
		e.setBotFailure(err, failedClasses)
		_ = e.db.RecordOutcome(actor, "traffic.bot-refresh", "launcher", state.OutcomeFailure)
		return err
	}
	if firstErr != nil {
		table.failed = true
		table.lastError = botFailureMessage(firstErr)
		table.failedClasses = maps.Clone(failedClasses)
	}
	e.bots.current.Store(table)
	if err = e.db.Record(actor, "traffic.bot-refresh", "launcher"); err != nil {
		return err
	}
	return firstErr
}

func downloadBotFeed(ctx context.Context, client *http.Client, src BotSource, entries map[netip.Prefix][]string) error {
	if !validBotClass(src.Class) || validateBotSourceURL(src.URL) != nil {
		return ErrBotSource
	}
	if client == nil {
		client = newBotFeedClient(nil)
	} else {
		cloned := *client
		cloned.CheckRedirect = botFeedCheckRedirect
		client = &cloned
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return ErrBotSource
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9")
	req.Header.Set("User-Agent", "neosco-launcher")
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		if errors.Is(err, ErrBotSource) {
			return ErrBotSource
		}
		return errBotDownload
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w (HTTP %d)", errBotDownload, res.StatusCode)
	}
	if res.ContentLength > maxBotFeedBytes {
		return errBotLimit
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBotFeedBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errBotDownload
	}
	if int64(len(raw)) > maxBotFeedBytes {
		return errBotLimit
	}
	return parseBotFeedPayload(raw, src.Class, entries)
}

func parseBotFeedPayload(raw []byte, class string, entries map[netip.Prefix][]string) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return errBotFormat
	}
	addPrefix := func(s string) error {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, err := netip.ParseAddr(s)
			if err != nil || addr.Zone() != "" || addr.Is4In6() {
				return errBotFormat
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return errBotFormat
		}
		p = p.Masked()
		existing := entries[p]
		if slices.Contains(existing, class) {
			return nil
		}
		if len(existing) == 0 && len(entries) >= maxBotNetworks {
			return errBotLimit
		}
		entries[p] = append(existing, class)
		return nil
	}

	added := 0
	if strings.HasPrefix(trimmed, "{") {
		var doc struct {
			Prefixes []struct {
				IPv4Prefix string `json:"ipv4Prefix"`
				IPv6Prefix string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return errBotFormat
		}
		for _, item := range doc.Prefixes {
			if item.IPv4Prefix != "" {
				if err := addPrefix(item.IPv4Prefix); err != nil {
					return err
				}
				added++
			}
			if item.IPv6Prefix != "" {
				if err := addPrefix(item.IPv6Prefix); err != nil {
					return err
				}
				added++
			}
		}
	} else {
		scanner := bufio.NewScanner(strings.NewReader(trimmed))
		scanner.Buffer(make([]byte, 4096), 4096)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := addPrefix(line); err != nil {
				return err
			}
			added++
		}
		if scanner.Err() != nil {
			return errBotFormat
		}
	}
	if added == 0 {
		return errBotFormat
	}
	return nil
}

func writeBotCache(dir string, entries map[netip.Prefix][]string) (*botTable, error) {
	lines := make([]string, 0, len(entries))
	for prefix, classes := range entries {
		for _, cls := range classes {
			lines = append(lines, prefix.String()+","+cls)
		}
	}
	sort.Strings(lines)
	f, err := os.CreateTemp(dir, ".verified-bots-*.csv")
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
	_, writeErr := fmt.Fprintf(w, "%s\nnetwork,bot\n", botCacheHeaderMarkerLine)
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
	table, err := loadBotFile(temp)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(dir, "verified-bots.csv")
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

func loadBotFile(name string) (*botTable, error) {
	const maxSize = 32 << 20
	info, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil, errBotData
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	table := &botTable{networks: map[netip.Prefix][]string{}, updatedAt: info.ModTime().Unix()}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 4096)
	total := 0
	first := true
	for scanner.Scan() {
		total += len(scanner.Bytes()) + 1
		if total > maxSize+1 {
			return nil, errBotData
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if first && line == "network,bot" {
			first = false
			continue
		}
		first = false
		raw, cls, ok := strings.Cut(line, ",")
		if !ok || !validBotClass(cls) {
			return nil, errBotData
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
			return nil, errBotData
		}
		existing := table.networks[prefix]
		if slices.Contains(existing, cls) {
			continue
		}
		if len(existing) == 0 && len(table.networks) >= maxBotNetworks {
			return nil, errBotData
		}
		if !slices.Contains(table.widths, prefix.Bits()) {
			table.widths = append(table.widths, prefix.Bits())
		}
		table.networks[prefix] = append(existing, cls)
	}
	if scanner.Err() != nil || len(table.networks) == 0 {
		return nil, errBotData
	}
	slices.Sort(table.widths)
	slices.Reverse(table.widths)
	return table, nil
}

func (e *Engine) loadBots() {
	if e.db == nil {
		return
	}
	table, err := loadBotFile(filepath.Join(e.db.DataDir(), "verified-bots.csv"))
	if err != nil {
		next := &botTable{failed: !os.IsNotExist(err)}
		if !os.IsNotExist(err) {
			next.lastError = botFailureMessage(err)
		}
		if old := e.bots.current.Load(); old != nil && len(old.networks) != 0 {
			next.networks, next.widths, next.updatedAt = old.networks, old.widths, old.updatedAt
			next.failed = true
			if next.lastError == "" {
				next.lastError = "Verified-bot feed cache is unavailable."
			}
		}
		e.bots.current.Store(next)
		return
	}
	e.bots.current.Store(table)
}

func (e *Engine) reloadBotsLocked(actor string) error {
	if e.db != nil {
		if err := e.db.Record(actor, "traffic.bot-reload", "launcher"); err != nil {
			return err
		}
	}
	e.loadBots()
	return nil
}

func (e *Engine) BotFeedStatus() BotFeedStatus {
	if table := e.bots.current.Load(); table != nil {
		return BotFeedStatus{
			Networks:      len(table.networks),
			Failed:        table.failed,
			UpdatedAt:     table.updatedAt,
			Error:         table.lastError,
			FailedClasses: maps.Clone(table.failedClasses),
		}
	}
	return BotFeedStatus{}
}

// matchVerifiedBot returns the matched verified-bot class if ip belongs to an
// allowlisted crawler CIDR feed (or passes opt-in cached FCrDNS).
func (e *Engine) matchVerifiedBot(ctx context.Context, p *policy, ip netip.Addr, ua string) string {
	if len(p.VerifiedBots) == 0 || !ip.IsValid() {
		return ""
	}
	if table := e.bots.current.Load(); table != nil && len(table.networks) > 0 {
		for _, bits := range table.widths {
			if bits > ip.BitLen() {
				continue
			}
			if classes := table.networks[netip.PrefixFrom(ip, bits).Masked()]; len(classes) > 0 {
				for _, cls := range classes {
					if slices.Contains(p.VerifiedBots, cls) {
						return cls
					}
				}
			}
		}
	}
	if p.BotReverseDNS && ua != "" {
		return e.verifyBotRDNS(ctx, p.VerifiedBots, ip, ua)
	}
	return ""
}

func (e *Engine) verifyBotRDNS(ctx context.Context, allowed []string, ip netip.Addr, ua string) string {
	// Only attempt FCrDNS when the User-Agent claims one of the allowed bot classes.
	claimed := ""
	lowerUA := strings.ToLower(ua)
	for _, cls := range allowed {
		spec, ok := botClassByID(cls)
		if !ok || len(spec.rdnsSuffixes) == 0 {
			continue
		}
		for _, tok := range spec.uaTokens {
			if strings.Contains(lowerUA, tok) {
				claimed = cls
				break
			}
		}
		if claimed != "" {
			break
		}
	}
	if claimed == "" {
		return ""
	}

	ip = ip.Unmap()
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	if cached, hit, _ := e.botRDNS.lookup(ip, now); hit {
		if cached != "" && slices.Contains(allowed, cached) {
			return cached
		}
		return ""
	}
	if ctx.Err() != nil {
		return ""
	}

	sfKey := ip.String() + "\x00" + claimed
	ch := e.botRDNS.group.DoChan(sfKey, func() (any, error) {
		now := time.Now()
		cached, hit, resolver := e.botRDNS.lookup(ip, now)
		if hit {
			return cached, nil
		}
		if resolver == nil {
			resolver = net.DefaultResolver
		}

		sem := e.botRDNS.semaphore()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			return "", errBotRDNSBusy
		}

		spec, _ := botClassByID(claimed)
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), botRDNSTimeout)
		defer cancel()

		matched := ""
		names, err := resolver.LookupAddr(lookupCtx, ip.String())
		if err == nil {
			checked := 0
			for _, rawName := range names {
				host := strings.ToLower(strings.TrimSuffix(rawName, "."))
				suffixOK := false
				for _, suffix := range spec.rdnsSuffixes {
					if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
						suffixOK = true
						break
					}
				}
				if !suffixOK {
					continue
				}
				if checked >= maxBotRDNSPTRChecks {
					break
				}
				checked++
				addrs, err := resolver.LookupIPAddr(lookupCtx, host)
				if err != nil {
					continue
				}
				for _, a := range addrs {
					if parsed, ok := netip.AddrFromSlice(a.IP); ok && parsed.Unmap() == ip {
						matched = claimed
						break
					}
				}
				if matched != "" {
					break
				}
			}
		}

		e.botRDNS.store(ip, matched, time.Now())
		return matched, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			return ""
		}
		if matched, ok := res.Val.(string); ok && matched != "" && slices.Contains(allowed, matched) {
			return matched
		}
		return ""
	case <-ctx.Done():
		return ""
	}
}
