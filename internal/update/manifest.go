// Package update verifies, stages and applies signed launcher updates.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

var (
	ErrKey       = errors.New("update public key is not configured")
	ErrSignature = errors.New("update metadata signature is invalid")
	ErrMetadata  = errors.New("invalid update metadata")
	ErrURL       = errors.New("use an HTTPS update URL without credentials, query or fragment")
	ErrConnect   = errors.New("update source is unreachable")
	ErrRedirect  = errors.New("update redirects are disabled")
	ErrIntegrity = errors.New("update artifact failed size or SHA-256 verification")
	ErrArtifact  = errors.New("update artifact is unavailable for this platform")
	ErrSelfCheck = errors.New("staged launcher failed self-check")
)

// DefaultMetadataURL is the public signed update feed published with every
// GitHub release. Redirects to GitHub release asset hosts are permitted only
// for this repository's release URLs; the envelope signature is always checked.
const DefaultMetadataURL = "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json"

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidDigest reports whether a digest uses the signed artifact's SHA-256 format.
func ValidDigest(s string) bool { return digestPattern.MatchString(s) }

var commitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
var archPattern = regexp.MustCompile(`^[a-z0-9]+$`)

type Artifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Schema      int        `json:"schema"`
	Version     string     `json:"version"`
	Commit      string     `json:"commit"`
	PublishedAt string     `json:"publishedAt,omitempty"`
	Notes       string     `json:"notes,omitempty"`
	Artifacts   []Artifact `json:"artifacts"`
}

type envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type CheckResult struct {
	Current     string `json:"current"`
	Version     string `json:"version,omitempty"`
	Commit      string `json:"commit,omitempty"`
	PublishedAt string `json:"publishedAt,omitempty"`
	Notes       string `json:"notes,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Available   bool   `json:"available"`
	CheckedAt   int64  `json:"checkedAt"`
	NextCheck   int64  `json:"nextCheck,omitempty"`
	Error       string `json:"error,omitempty"`
}

func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrKey
	}
	return ed25519.PublicKey(raw), nil
}

func ValidateURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\\r\n") {
		return nil, ErrURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return nil, ErrURL
	}
	u.Host = strings.ToLower(u.Host)
	return u, nil
}

// SignEnvelope validates a manifest and returns a canonical signed envelope.
func SignEnvelope(manifest Manifest, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize || !privateKey.Equal(ed25519.NewKeyFromSeed(privateKey.Seed())) || !validManifest(manifest) {
		return nil, ErrMetadata
	}
	payload, err := json.Marshal(manifest)
	if err != nil {
		return nil, ErrMetadata
	}
	signature := ed25519.Sign(privateKey, payload)
	return json.Marshal(envelope{
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(signature),
	})
}

func ParseEnvelope(data []byte, publicKey ed25519.PublicKey) (Manifest, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Manifest{}, ErrKey
	}
	var e envelope
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil || decoder.Decode(new(any)) != io.EOF || e.Payload == "" || e.Signature == "" {
		return Manifest{}, ErrMetadata
	}
	payload, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil || len(payload) == 0 || len(payload) > 64<<10 {
		return Manifest{}, ErrMetadata
	}
	signature, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Manifest{}, ErrSignature
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return Manifest{}, ErrSignature
	}
	var m Manifest
	decoder = json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil || decoder.Decode(new(any)) != io.EOF {
		return Manifest{}, ErrMetadata
	}
	if !validManifest(m) {
		return Manifest{}, ErrMetadata
	}
	return m, nil
}

func validManifest(m Manifest) bool {
	if m.Schema != 1 || m.Version == "" || strings.HasPrefix(m.Version, "v") || !semver.IsValid("v"+m.Version) || !commitPattern.MatchString(m.Commit) || len(m.Notes) > 16<<10 || len(m.Artifacts) == 0 || len(m.Artifacts) > 16 {
		return false
	}
	if m.PublishedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.PublishedAt); err != nil {
			return false
		}
	}
	seen := map[string]bool{}
	for _, a := range m.Artifacts {
		if a.OS != "*" && !archPattern.MatchString(a.OS) || a.Arch != "*" && !archPattern.MatchString(a.Arch) || a.Size < 1 || a.Size > 256<<20 || !ValidDigest(a.SHA256) || len(a.Path) == 0 || len(a.Path) > 200 || strings.ContainsAny(a.Path, "\\\x00\r\n") || strings.HasPrefix(a.Path, "/") || !filepath.IsLocal(filepath.FromSlash(a.Path)) || strings.Contains(a.Path, "..") {
			return false
		}
		key := a.OS + "/" + a.Arch
		if seen[key] || a.OS == "*" && a.Arch != "*" || a.Arch == "*" && a.OS != "*" {
			return false
		}
		seen[key] = true
	}
	return true
}

func githubReleaseSource(metadataURL string) bool {
	u, err := ValidateURL(metadataURL)
	if err != nil {
		return false
	}
	return u.Host == "github.com" && strings.HasPrefix(u.Path, "/NEOSCO-ORG/neosco-launcher/releases/")
}

func safeGitHubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || req.URL.Scheme != "https" {
		return ErrRedirect
	}
	switch strings.ToLower(req.URL.Hostname()) {
	case "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return nil
	default:
		return ErrRedirect
	}
}

func redirectPolicy(metadataURL string) func(*http.Request, []*http.Request) error {
	if githubReleaseSource(metadataURL) {
		return safeGitHubRedirect
	}
	return func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
}

func FetchManifest(ctx context.Context, metadataURL string, publicKey ed25519.PublicKey, transport http.RoundTripper) (Manifest, error) {
	u, err := ValidateURL(metadataURL)
	if err != nil {
		return Manifest{}, err
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return Manifest{}, ErrKey
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: redirectPolicy(metadataURL)}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return Manifest{}, ErrURL
	}
	req.Header.Set("Accept", "application/json")
	// Keep both attempts within the admin server's write deadline. Only
	// metadata GETs are retried, never verification or installation.
	data, retry, err := readMetadata(client, req)
	if retry && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return Manifest{}, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		data, _, err = readMetadata(client, req.Clone(ctx))
	}
	if err != nil {
		return Manifest{}, err
	}
	return ParseEnvelope(data, publicKey)
}

// Never include transport errors, response bodies or signed redirect URLs in
// persisted check results. Keep the reason actionable for offline hosts.
func metadataFailure(err error) ([]byte, bool, error) {
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	var timeout net.Error
	switch {
	case errors.Is(err, ErrRedirect):
		return nil, false, ErrRedirect
	case errors.Is(err, context.Canceled):
		return nil, false, context.Canceled
	case errors.As(err, &cert):
		return nil, false, fmt.Errorf("%w (TLS certificate verification failed)", ErrConnect)
	case errors.As(err, &dns):
		return nil, !dns.IsNotFound, fmt.Errorf("%w (DNS lookup failed)", ErrConnect)
	case errors.As(err, &timeout) && timeout.Timeout():
		return nil, true, fmt.Errorf("%w (request timed out)", ErrConnect)
	default:
		return nil, true, fmt.Errorf("%w (connection interrupted or refused)", ErrConnect)
	}
}

func readMetadata(client *http.Client, req *http.Request) ([]byte, bool, error) {
	res, err := client.Do(req)
	if err != nil {
		return metadataFailure(err)
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status/100 == 3 {
		return nil, false, ErrRedirect
	}
	if status != http.StatusOK {
		retry := (status == 408 || status == 500 || status == 502 || status == 503 || status == 504) && res.Header.Get("Retry-After") == ""
		return nil, retry, fmt.Errorf("%w (HTTP %d)", ErrConnect, status)
	}
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return metadataFailure(err)
	}
	if len(data) > limit {
		return nil, false, ErrMetadata
	}
	return data, false, nil
}

func normalizeVersion(version string) string {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if i := strings.IndexByte(version, '+'); i >= 0 {
		version = version[:i]
	}
	return version
}

func VersionMatches(actual, wanted string) bool {
	a, w := normalizeVersion(actual), normalizeVersion(wanted)
	return a == w || strings.HasPrefix(a, w+"+")
}

func Newer(current, latest string) bool {
	c, l := normalizeVersion(current), normalizeVersion(latest)
	if !semver.IsValid("v" + l) {
		return false
	}
	if !semver.IsValid("v" + c) {
		return true
	}
	return semver.Compare("v"+l, "v"+c) > 0
}

func SelectArtifact(m Manifest, goos, goarch string) (Artifact, error) {
	var wildcard *Artifact
	for i := range m.Artifacts {
		a := m.Artifacts[i]
		if a.OS == goos && a.Arch == goarch {
			return a, nil
		}
		if a.OS == "*" && a.Arch == "*" {
			copy := a
			wildcard = &copy
		}
	}
	if wildcard != nil {
		return *wildcard, nil
	}
	return Artifact{}, ErrArtifact
}

func ArtifactURL(metadataURL string, artifact Artifact) (*url.URL, error) {
	base, err := ValidateURL(metadataURL)
	if err != nil {
		return nil, err
	}
	ref, err := url.Parse(artifact.Path)
	if err != nil || ref.IsAbs() || ref.Host != "" || ref.RawQuery != "" || ref.Fragment != "" || strings.HasPrefix(ref.Path, "/") || !filepath.IsLocal(filepath.FromSlash(ref.Path)) || strings.Contains(artifact.Path, "..") {
		return nil, ErrMetadata
	}
	dir := base.Path
	if i := strings.LastIndex(dir, "/"); i >= 0 {
		dir = dir[:i+1]
	} else {
		dir = "/"
	}
	base.Path = path.Clean(dir + ref.Path)
	if !strings.HasPrefix(base.Path, "/") {
		base.Path = "/" + base.Path
	}
	if base.Scheme != "https" || base.Host != strings.ToLower(base.Host) {
		return nil, ErrURL
	}
	return base, nil
}

func Check(ctx context.Context, current, metadataURL string, publicKey ed25519.PublicKey, transport http.RoundTripper, now time.Time) (CheckResult, error) {
	result := CheckResult{Current: current, CheckedAt: now.Unix()}
	m, err := FetchManifest(ctx, metadataURL, publicKey, transport)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result.Version = m.Version
	result.Commit = m.Commit
	result.PublishedAt = m.PublishedAt
	result.Notes = m.Notes
	result.Available = Newer(current, m.Version)
	artifact, err := SelectArtifact(m, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		result.Error = err.Error()
		return result, err
	}
	result.SHA256 = artifact.SHA256
	result.Size = artifact.Size
	return result, nil
}

// DesktopArtifactTarget maps a runtime OS/arch to the desktop installer entry
// carried in signed update.json manifests.
func DesktopArtifactTarget(goos, goarch string) (string, string, bool) {
	switch goos {
	case "windows":
		if goarch == "amd64" {
			return "windowsdesktop", "amd64", true
		}
	case "darwin":
		if goarch == "amd64" || goarch == "arm64" {
			return "darwindesktop", "universal", true
		}
	}
	return "", "", false
}

// SelectDesktopArtifact returns the exact desktop installer artifact for goos/goarch.
// It never falls back to a wildcard entry.
func SelectDesktopArtifact(m Manifest, goos, goarch string) (Artifact, error) {
	targetOS, targetArch, ok := DesktopArtifactTarget(goos, goarch)
	if !ok {
		return Artifact{}, ErrArtifact
	}
	for i := range m.Artifacts {
		a := m.Artifacts[i]
		if a.OS == targetOS && a.Arch == targetArch {
			return a, nil
		}
	}
	return Artifact{}, ErrArtifact
}

// DesktopCheckResult is the JSON contract emitted by `desktop-update check`.
type DesktopCheckResult struct {
	Supported          bool   `json:"supported"`
	KeyConfigured      bool   `json:"keyConfigured"`
	Current            string `json:"current"`
	URL                string `json:"url"`
	Version            string `json:"version,omitempty"`
	Commit             string `json:"commit,omitempty"`
	PublishedAt        string `json:"publishedAt,omitempty"`
	Notes              string `json:"notes,omitempty"`
	Available          bool   `json:"available"`
	InstallerAvailable bool   `json:"installerAvailable"`
	ArtifactPath       string `json:"artifactPath,omitempty"`
	SHA256             string `json:"sha256,omitempty"`
	Size               int64  `json:"size,omitempty"`
	ReleaseURL         string `json:"releaseUrl,omitempty"`
	CheckedAt          int64  `json:"checkedAt"`
	Error              string `json:"error,omitempty"`
}

// CheckDesktop checks a signed update manifest for a desktop shell update.
// Missing desktop installer entries in older manifests keep Available set with
// InstallerAvailable=false so the shell can fall back to the release link.
func CheckDesktop(ctx context.Context, current, metadataURL string, publicKey ed25519.PublicKey, transport http.RoundTripper, now time.Time) DesktopCheckResult {
	_, _, supported := DesktopArtifactTarget(runtime.GOOS, runtime.GOARCH)
	result := DesktopCheckResult{
		Supported:     supported,
		KeyConfigured: len(publicKey) == ed25519.PublicKeySize,
		Current:       current,
		URL:           metadataURL,
		CheckedAt:     now.Unix(),
	}
	if !supported {
		result.Error = ErrArtifact.Error()
		return result
	}
	if !result.KeyConfigured {
		result.Error = ErrKey.Error()
		return result
	}
	m, err := FetchManifest(ctx, metadataURL, publicKey, transport)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Version = m.Version
	result.Commit = m.Commit
	result.PublishedAt = m.PublishedAt
	result.Notes = m.Notes
	result.Available = Newer(current, m.Version)
	if githubReleaseSource(metadataURL) {
		result.ReleaseURL = "https://github.com/NEOSCO-ORG/neosco-launcher/releases/tag/v" + m.Version
	}
	artifact, err := SelectDesktopArtifact(m, runtime.GOOS, runtime.GOARCH)
	if err == nil {
		result.InstallerAvailable = true
		result.ArtifactPath = artifact.Path
		result.SHA256 = artifact.SHA256
		result.Size = artifact.Size
	} else if !errors.Is(err, ErrArtifact) {
		result.Error = err.Error()
	}
	return result
}
