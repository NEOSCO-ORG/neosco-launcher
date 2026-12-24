package hosting

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var errACME = errors.New("check ACME hostnames, HTTPS directory, terms acceptance and private cache permissions")

type automatic struct {
	manager *autocert.Manager
	hosts   map[string]bool
	// Observations from ordinary handshakes, guarded by Certificate.mu.
	expiry   map[string]time.Time
	failures map[string]bool
}

func AutomaticCertificate(dir, names, directory, email, accept string) (*Certificate, error) {
	if accept != "yes" {
		return nil, errACME
	}
	if directory == "" {
		directory = autocert.DefaultACMEDirectory
	}
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || strings.ContainsAny(email, "\r\n") {
		return nil, errACME
	}
	hosts := map[string]bool{}
	var allow []string
	for _, raw := range strings.Split(names, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if len(name) > 253 || net.ParseIP(name) != nil || !strings.Contains(name, ".") || hosts[name] {
			return nil, errACME
		}
		for _, part := range strings.Split(name, ".") {
			if !dnsName.MatchString(part) {
				return nil, errACME
			}
		}
		allow = append(allow, name)
		hosts[name] = true
	}
	// Never reuse an account key or staging certificate across authorities.
	path := filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256([]byte(directory))))
	for _, d := range []string{dir, path} {
		if err = os.MkdirAll(d, 0700); err != nil {
			return nil, errACME
		}
		st, err := os.Lstat(d)
		if err != nil || !st.IsDir() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
			return nil, errACME
		}
	}
	manager := &autocert.Manager{Prompt: autocert.AcceptTOS, Email: email, Cache: autocert.DirCache(path), HostPolicy: autocert.HostWhitelist(allow...), Client: &acme.Client{DirectoryURL: directory, HTTPClient: &http.Client{Timeout: 30 * time.Second}}}
	return &Certificate{automatic: &automatic{manager: manager, hosts: hosts, expiry: map[string]time.Time{}, failures: map[string]bool{}}}, nil
}

func (c *Certificate) Allows(name string) bool {
	return c != nil && c.automatic != nil && c.automatic.hosts[strings.ToLower(name)]
}
func (c *Certificate) automaticConfig() *tls.Config {
	a := c.automatic
	cfg := a.manager.TLSConfig()
	cfg.MinVersion = tls.VersionTLS12
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := strings.ToLower(hello.ServerName)
		if !c.Allows(name) {
			return nil, errCertificate
		}
		pair, err := a.manager.GetCertificate(hello)
		if len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == acme.ALPNProto {
			if err != nil {
				return nil, errCertificate
			}
			return pair, nil
		}
		var leaf *x509.Certificate
		if err == nil {
			leaf, err = x509.ParseCertificate(pair.Certificate[0])
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil || !valid(leaf) || leaf.VerifyHostname(name) != nil {
			a.failures[name] = true
			return nil, errCertificate
		}
		delete(a.failures, name)
		a.expiry[name] = leaf.NotAfter
		return pair, nil
	}
	return cfg
}

// Only redirect explicitly approved hostnames. Never copy an arbitrary Host.
func (c *Certificate) Redirect(from, to string) http.Handler {
	if c.automatic == nil {
		return Redirect(from, to)
	}
	_, port, _ := net.SplitHostPort(to)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Host
		if host, _, err := net.SplitHostPort(name); err == nil {
			name = host
		}
		if !c.Allows(name) {
			http.NotFound(w, r)
			return
		}
		target := url.URL{Scheme: "https", Host: net.JoinHostPort(name, port), Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}
