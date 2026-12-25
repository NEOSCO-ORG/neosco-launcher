// Package releases discovers accessible release catalogs without installing files.
package releases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/mod/semver"
)

const maxConcurrency = 16

var (
	ErrURL            = errors.New("use an HTTPS base URL without credentials, query or fragment")
	ErrBlockedHost    = errors.New("release source host resolves to a restricted network address")
	ErrConnect        = errors.New("release source is unreachable")
	ErrAuth           = errors.New("release source rejected the credential")
	ErrAccess         = errors.New("repository or channel unavailable to this credential")
	ErrMissing        = errors.New("release metadata is missing")
	ErrCatalogMissing = errors.New("connected, but no readable catalog was found. Ask the publisher to add catalog.json at the repository root and verify read access")
	ErrCatalogInvalid = errors.New("no valid catalog found. Check catalog.json for schemaVersion 1 and a nonempty list of unique channels")
	ErrMetadata       = errors.New("invalid release metadata")
	ErrRedirect       = errors.New("release source redirects are disabled")
	ErrConflict       = errors.New("required repositories disagree on release identity or digest")
	name              = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	digest            = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Client struct {
	base, token string
	repository  string
	http        *http.Client
}

var (
	restrictedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	defaultSafeTransport = sync.OnceValue(func() *http.Transport {
		return newSafeTransport(net.DefaultResolver, nil)
	})
)

type netIPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func allowedReleasePrefixes() []netip.Prefix {
	raw := strings.TrimSpace(os.Getenv("NEOSCO_RELEASE_ALLOWED_HOSTS"))
	if raw == "" {
		return nil
	}
	var prefixes []netip.Prefix
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			addr := prefix.Addr().Unmap().WithZone("")
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() {
				bits -= 96
			}
			if bits >= 0 && bits <= addr.BitLen() {
				prefixes = append(prefixes, netip.PrefixFrom(addr, bits).Masked())
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap().WithZone("")
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}

func isRestrictedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	for _, prefix := range allowedReleasePrefixes() {
		if prefix.Contains(addr) {
			return false
		}
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || !addr.IsGlobalUnicast() {
		return true
	}
	for _, prefix := range restrictedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func lookupNetwork(network string) string {
	switch network {
	case "tcp4":
		return "ip4"
	case "tcp6":
		return "ip6"
	default:
		return "ip"
	}
}

func safeDialContext(resolver netIPResolver, dial func(ctx context.Context, network, address string) (net.Conn, error)) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrBlockedHost
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isRestrictedAddr(addr) {
				return nil, ErrBlockedHost
			}
			return dial(ctx, network, net.JoinHostPort(addr.Unmap().WithZone("").String(), port))
		}
		addrs, err := resolver.LookupNetIP(ctx, lookupNetwork(network), host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, ErrConnect
		}
		for _, addr := range addrs {
			if isRestrictedAddr(addr) {
				return nil, ErrBlockedHost
			}
		}
		var lastErr error
		for _, addr := range addrs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			conn, err := dial(ctx, network, net.JoinHostPort(addr.Unmap().WithZone("").String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func newSafeTransport(resolver netIPResolver, dial func(ctx context.Context, network, address string) (net.Conn, error)) *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	if dial == nil {
		if tr.DialContext != nil {
			dial = tr.DialContext
		} else {
			dial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
	}
	if tr.MaxIdleConnsPerHost < maxConcurrency {
		tr.MaxIdleConnsPerHost = maxConcurrency
	}
	tr.DialContext = safeDialContext(resolver, dial)
	return tr
}

func New(base, token string, transport http.RoundTripper) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || strings.ContainsAny(base, "#\\\r\n") {
		return nil, ErrURL
	}
	if transport == nil {
		if addr, err := netip.ParseAddr(u.Hostname()); err == nil && isRestrictedAddr(addr) {
			return nil, ErrBlockedHost
		}
		transport = defaultSafeTransport()
	}
	return &Client{base: strings.TrimRight(u.String(), "/"), token: token, http: &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Open uses the repository API for Keeper and a single catalog root
// when the operator selected a direct HTTPS repository.
func Open(base, token, repository string, transport http.RoundTripper) (*Client, error) {
	if repository != "" && (!name.MatchString(repository) || token == "") {
		return nil, ErrMetadata
	}
	c, err := New(base, token, transport)
	if err != nil {
		return nil, err
	}
	c.repository = repository
	return c, nil
}

func (c *Client) artifactURL(repo, path string) string {
	if c.repository != "" {
		return c.base + "/" + path
	}
	return c.base + "/api/v1/repositories/" + repo + "/download/" + path
}

func (c *Client) fetch(ctx context.Context, path string, body []byte, target any) (string, error) {
	method := "GET"
	if body != nil {
		method = "POST"
	}
	targetURL := c.base + "/api/v1/" + path
	if c.repository != "" {
		relative, ok := strings.CutPrefix(path, "repositories/"+c.repository+"/download/")
		if !ok || body != nil || !validPath(relative) {
			return "", ErrAccess
		}
		targetURL = c.artifactURL(c.repository, relative)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(body))
	if err != nil {
		return "", ErrURL
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	} else {
		if c.token == "" {
			return "", ErrAuth
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedHost) {
			return "", ErrBlockedHost
		}
		return "", ErrConnect
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 401:
		return "", ErrAuth
	case 403:
		return "", ErrAccess
	case 404:
		return "", ErrMissing
	default:
		if res.StatusCode/100 == 3 {
			return "", ErrRedirect
		}
		return "", ErrConnect
	}
	const limit = 2 << 20
	payload, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(payload) > limit || json.Unmarshal(payload, target) != nil {
		return "", ErrMetadata
	}
	hash := sha256.Sum256(payload)
	return hex.EncodeToString(hash[:]), nil
}
func (c *Client) Login(ctx context.Context, user, password string) (string, error) {
	if user == "" || password == "" {
		return "", ErrAuth
	}
	body, _ := json.Marshal(map[string]string{"username": user, "password": password})
	var response struct {
		Token string `json:"access_token"`
	}
	if _, err := c.fetch(ctx, "auth/login", body, &response); err != nil {
		return "", err
	}
	if response.Token == "" {
		return "", ErrAuth
	}
	c.token = response.Token
	return response.Token, nil
}

type Catalog struct {
	Repo     string   `json:"repository"`
	Channels []string `json:"channels"`
	Schema   int      `json:"schemaVersion"`
}

type repoPage struct {
	Items      []struct{ Key string }
	Pagination struct {
		Page  int
		Pages int `json:"total_pages"`
	}
}

func runBounded(ctx context.Context, count int, fn func(context.Context, int) error) error {
	if count <= 0 {
		return nil
	}
	workers := min(maxConcurrency, count)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		next     atomic.Int64
		mu       sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		mu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= count {
					return
				}
				if runCtx.Err() != nil {
					recordErr(ErrConnect)
					return
				}
				if err := fn(runCtx, i); err != nil {
					recordErr(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func (c *Client) fetchRepoPage(ctx context.Context, page int) (repoPage, error) {
	var result repoPage
	if _, err := c.fetch(ctx, "repositories?page="+strconv.Itoa(page)+"&per_page=100", nil, &result); err != nil {
		return repoPage{}, err
	}
	if result.Items == nil || result.Pagination.Page != page || result.Pagination.Pages < 0 || result.Pagination.Pages > 100 || len(result.Items) > 100 {
		return repoPage{}, ErrMetadata
	}
	return result, nil
}

func (c *Client) repositories(ctx context.Context) ([]string, error) {
	if c.repository != "" {
		return []string{c.repository}, nil
	}
	first, err := c.fetchRepoPage(ctx, 1)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	keys := make([]string, 0, len(first.Items))
	for _, item := range first.Items {
		if !name.MatchString(item.Key) || seen[item.Key] {
			return nil, ErrMetadata
		}
		seen[item.Key] = true
		keys = append(keys, item.Key)
	}
	totalPages := first.Pagination.Pages
	if totalPages <= 1 {
		return keys, nil
	}
	pages := make([]repoPage, totalPages-1)
	err = runBounded(ctx, totalPages-1, func(pctx context.Context, i int) error {
		res, err := c.fetchRepoPage(pctx, i+2)
		if err != nil {
			return err
		}
		pages[i] = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		for _, item := range p.Items {
			if !name.MatchString(item.Key) || seen[item.Key] {
				return nil, ErrMetadata
			}
			seen[item.Key] = true
			keys = append(keys, item.Key)
		}
	}
	return keys, nil
}
func (c *Client) catalog(ctx context.Context, key string) (Catalog, error) {
	var v Catalog
	_, err := c.fetch(ctx, "repositories/"+key+"/download/catalog.json", nil, &v)
	if err != nil {
		return Catalog{}, err
	}
	if v.Schema != 1 || len(v.Channels) == 0 || len(v.Channels) > 512 {
		return Catalog{}, ErrMetadata
	}
	seen := map[string]bool{}
	for _, ch := range v.Channels {
		if !name.MatchString(ch) || seen[ch] {
			return Catalog{}, ErrMetadata
		}
		seen[ch] = true
	}
	v.Repo = key
	return v, nil
}
func (c *Client) Discover(ctx context.Context) ([]Catalog, error) {
	keys, err := c.repositories(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return []Catalog{}, nil
	}
	type catalogResult struct {
		catalog Catalog
		err     error
	}
	results := make([]catalogResult, len(keys))
	err = runBounded(ctx, len(keys), func(dctx context.Context, i int) error {
		v, err := c.catalog(dctx, keys[i])
		if err == ErrAccess || err == ErrMissing || err == ErrMetadata {
			results[i].err = err
			return nil
		}
		if err != nil {
			return err
		}
		results[i].catalog = v
		return nil
	})
	if err != nil {
		return nil, err
	}
	catalogs := []Catalog{}
	var unavailable error
	for _, res := range results {
		if res.err != nil {
			if res.err == ErrMetadata {
				unavailable = ErrCatalogInvalid
			} else if res.err == ErrMissing && unavailable != ErrCatalogInvalid {
				unavailable = ErrCatalogMissing
			} else if unavailable == nil {
				unavailable = ErrAccess
			}
			continue
		}
		catalogs = append(catalogs, res.catalog)
	}
	if len(catalogs) == 0 && unavailable != nil {
		return catalogs, unavailable
	}
	return catalogs, nil
}

type Compatibility struct {
	API        string `json:"api,omitempty"`
	Standalone bool   `json:"standalone"`
	Parallel   bool   `json:"parallel"`
	Minimum    int    `json:"minimumSchema"`
	Maximum    int    `json:"maximumSchema"`
}
type Artifact struct {
	Kind          string        `json:"kind"`
	Compatibility Compatibility `json:"compatibility"`
	Component     string        `json:"component"`
	Variant       string        `json:"variant"`
	Version       string        `json:"version"`
	OS            string        `json:"os"`
	Arch          string        `json:"arch"`
	Path          string        `json:"path"`
	Size          int64         `json:"size"`
	SHA           string        `json:"sha256"`
	Source        struct {
		Ref    string `json:"ref"`
		Commit string `json:"commit"`
		ID     string `json:"id"`
	} `json:"source"`
}
type Index struct {
	Schema    int        `json:"schemaVersion"`
	Channel   string     `json:"channel"`
	Sequence  int64      `json:"sequence"`
	Generated time.Time  `json:"generatedAt"`
	Artifacts []Artifact `json:"artifacts"`
	Digest    string     `json:"-"`
}

func (c *Client) readIndex(ctx context.Context, repo, channel string) (Index, error) {
	catalog, err := c.catalog(ctx, repo)
	if err != nil {
		return Index{}, err
	}
	if !slices.Contains(catalog.Channels, channel) {
		return Index{}, ErrAccess
	}
	var idx Index
	idx.Digest, err = c.fetch(ctx, "repositories/"+repo+"/download/"+channel+"/index.json", nil, &idx)
	if err != nil {
		return Index{}, err
	}
	if idx.Schema != 1 || idx.Channel != channel || idx.Sequence < 1 || idx.Generated.IsZero() || idx.Artifacts == nil {
		return Index{}, ErrMetadata
	}
	for _, a := range idx.Artifacts {
		if a.Compatibility.API != "" && !name.MatchString(a.Compatibility.API) || !name.MatchString(a.Component) || a.Variant != "" && !name.MatchString(a.Variant) || !semver.IsValid("v"+a.Version) || !digest.MatchString(a.SHA) || a.Size < 1 || !validPath(a.Path) || a.OS == "" || a.Arch == "" {
			return Index{}, ErrMetadata
		}
	}
	return idx, nil
}

func (c *Client) Read(ctx context.Context, repo, channel string) (Index, error) {
	keys, err := c.repositories(ctx)
	if err != nil {
		return Index{}, err
	}
	if !slices.Contains(keys, repo) {
		return Index{}, ErrAccess
	}
	return c.readIndex(ctx, repo, channel)
}

func (c *Client) ReadMany(ctx context.Context, repos []string, channel string) ([]Index, error) {
	if len(repos) == 0 {
		return []Index{}, nil
	}
	keys, err := c.repositories(ctx)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		allowed[k] = struct{}{}
	}
	for _, repo := range repos {
		if _, ok := allowed[repo]; !ok {
			return nil, ErrAccess
		}
	}
	indices := make([]Index, len(repos))
	err = runBounded(ctx, len(repos), func(rctx context.Context, i int) error {
		idx, err := c.readIndex(rctx, repos[i], channel)
		if err != nil {
			return err
		}
		indices[i] = idx
		return nil
	})
	if err != nil {
		return nil, err
	}
	return indices, nil
}

func Select(items []Artifact, component, variant, os, arch, pin string, prerelease bool) (Artifact, error) {
	var best Artifact
	rank := -1
	conflict := false
	for _, item := range items {
		if item.Component != component || item.Variant != variant || pin != "" && item.Version != pin || !prerelease && semver.Prerelease("v"+item.Version) != "" {
			continue
		}
		if item.OS != "*" && item.OS != os || item.Arch != "*" && item.Arch != arch {
			continue
		}
		score := 0
		if item.OS == os {
			score++
		}
		if item.Arch == arch {
			score++
		}
		cmp := semver.Compare("v"+item.Version, "v"+best.Version)
		if score == rank && cmp == 0 && (item.SHA != best.SHA || item.Compatibility != best.Compatibility || item.Kind != best.Kind || item.Source != best.Source) {
			conflict = true
		}
		if score > rank || score == rank && cmp > 0 {
			best = item
			rank = score
			conflict = false
		}
	}
	if rank < 0 {
		return Artifact{}, ErrMissing
	}
	if conflict {
		return Artifact{}, ErrConflict
	}
	return best, nil
}
