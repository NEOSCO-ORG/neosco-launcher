// Package fleet defines linked-launcher transport validation and live status.
package fleet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	Base        = "/neosco-launcher/"
	API         = Base + "api/v1/"
	HeaderKey   = "X-Neosco-Relay-Key"
	HeaderActor = "X-Neosco-Relay-Actor"
	HeaderDepth = "X-Neosco-Relay-Depth"
)

var (
	ErrURL = errors.New("use an HTTPS linked launcher URL without credentials, query or fragment; plain HTTP requires the explicit exception")
	ErrCA  = errors.New("provide one or more valid PEM certificates and an HTTPS transport")
)

type NodeStatus struct {
	Version            string `json:"version"`
	Schema             int    `json:"schema"`
	Health             string `json:"health"`
	Environments       int    `json:"environments"`
	PausedEnvironments int    `json:"pausedEnvironments"`
	Applications       int    `json:"applications"`
	Running            int    `json:"running"`
	Unhealthy          int    `json:"unhealthy"`
	Maintenance        int    `json:"maintenance"`
	Incidents          int    `json:"incidents"`
	CheckedAt          int64  `json:"checkedAt"`
}

type SpokeStatus struct {
	Key       string      `json:"key"`
	Name      string      `json:"name"`
	URL       string      `json:"url"`
	Online    bool        `json:"online"`
	Status    *NodeStatus `json:"status,omitempty"`
	Error     string      `json:"error,omitempty"`
	CheckedAt int64       `json:"checkedAt"`
}

type StatusError struct{ Code int }

func (e StatusError) Error() string { return fmt.Sprintf("linked launcher returned status %d", e.Code) }

func ValidateURL(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "#\\\r\n\t ") {
		return "", ErrURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", ErrURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return "", ErrURL
	}
	if u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return "", ErrURL
	}
	u.Scheme = scheme
	u.Path = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func ValidateCA(pemText string) error {
	if pemText == "" {
		return nil
	}
	if len(pemText) > 64<<10 || strings.ContainsRune(pemText, 0) || !x509.NewCertPool().AppendCertsFromPEM([]byte(pemText)) {
		return ErrCA
	}
	return nil
}

var defaultFleetTransport = func() *http.Transport {
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		cloned := def.Clone()
		cloned.DisableCompression = true
		cloned.ResponseHeaderTimeout = 30 * time.Second
		return cloned
	}
	return &http.Transport{DisableCompression: true, ResponseHeaderTimeout: 30 * time.Second}
}()

// NewTransport builds an http.RoundTripper for a linked launcher. When caPEM
// is non-empty, it validates caPEM size and NUL bytes, clones the base
// transport and system root pool once, and appends caPEM once.
func NewTransport(base http.RoundTripper, caPEM string) (http.RoundTripper, error) {
	if caPEM != "" {
		if len(caPEM) > 64<<10 || strings.ContainsRune(caPEM, 0) {
			return nil, ErrCA
		}
		var tr *http.Transport
		if base == nil {
			tr = defaultFleetTransport.Clone()
		} else if typed, ok := base.(*http.Transport); ok {
			tr = typed.Clone()
		} else {
			return nil, ErrCA
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, ErrCA
		}
		config := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		if tr.TLSClientConfig != nil {
			config = tr.TLSClientConfig.Clone()
			if config.MinVersion < tls.VersionTLS12 {
				config.MinVersion = tls.VersionTLS12
			}
			config.RootCAs = pool
		}
		tr.TLSClientConfig = config
		tr.DisableCompression = true
		if tr.ResponseHeaderTimeout == 0 {
			tr.ResponseHeaderTimeout = 30 * time.Second
		}
		return tr, nil
	}
	if base != nil {
		if typed, ok := base.(*http.Transport); ok && !typed.DisableCompression {
			cloned := typed.Clone()
			cloned.DisableCompression = true
			return cloned, nil
		}
		return base, nil
	}
	return defaultFleetTransport, nil
}

// NewHTTPClient disables redirects so relay credentials can never be
// forwarded to another origin. A custom CA is added to the system roots.
func NewHTTPClient(base http.RoundTripper, caPEM string) (*http.Client, error) {
	transport, err := NewTransport(base, caPEM)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type Client struct {
	BaseURL    string
	Credential string
	Actor      string
	HTTP       *http.Client
}

func NewClient(baseURL, credential, actor string, base http.RoundTripper, caPEM string) (*Client, error) {
	client, err := NewHTTPClient(base, caPEM)
	if err != nil {
		return nil, err
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Credential: credential, Actor: actor, HTTP: client}, nil
}

func (c *Client) Request(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	path = strings.TrimPrefix(path, "/")
	if path == "" || path == "fleet" || strings.HasPrefix(path, "fleet/") || strings.ContainsAny(path, "\\\x00\r\n") || strings.Contains(path, "..") {
		return nil, errors.New("invalid relay API path")
	}
	if c.BaseURL == "" || c.Credential == "" {
		return nil, errors.New("linked launcher is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+API+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set(HeaderKey, c.Credential)
	actor := c.Actor
	if actor == "" {
		actor = "hub"
	}
	req.Header.Set(HeaderActor, actor)
	req.Header.Set(HeaderDepth, "1")
	return req, nil
}

// Status fetches a live aggregate node status without copying state.
func (c *Client) Status(ctx context.Context) (NodeStatus, error) {
	var status NodeStatus
	req, err := c.Request(ctx, "GET", "node-status", nil)
	if err != nil {
		return status, err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return status, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return status, StatusError{Code: res.StatusCode}
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&status); err != nil || status.Version == "" || status.Health == "" {
		return NodeStatus{}, errors.New("invalid linked launcher status response")
	}
	return status, nil
}

func StatusErrorMessage(err error) string {
	var status StatusError
	if errors.As(err, &status) {
		switch status.Code {
		case http.StatusUnauthorized:
			return "linked launcher rejected the relay credential"
		case http.StatusForbidden:
			return "linked launcher denied relay access"
		case http.StatusTooManyRequests:
			return "linked launcher rate-limited failed relay attempts"
		default:
			if status.Code >= 300 && status.Code < 400 {
				return "linked launcher redirects are disabled"
			}
			return fmt.Sprintf("linked launcher returned status %d", status.Code)
		}
	}
	if errors.Is(err, ErrURL) || errors.Is(err, ErrCA) {
		return err.Error()
	}
	return "linked launcher is unreachable; check the URL, TLS certificate, relay listener and credential"
}
