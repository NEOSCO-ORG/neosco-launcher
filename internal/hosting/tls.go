package hosting

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type Certificate struct {
	dir     string
	mu      sync.RWMutex
	current *tls.Certificate
	failed  bool
}
type TLSStatus struct {
	Expires      time.Time `json:"expires"`
	ReloadFailed bool      `json:"reloadFailed"`
	Expiring     bool      `json:"expiring"`
}

var errCertificate = errors.New("check the application TLS certificate, private key, file permissions and validity period")

func LoadCertificate(dir string) (*Certificate, error) {
	c := &Certificate{dir: dir}
	if err := c.reload(); err != nil {
		return nil, err
	}
	return c, nil
}
func (c *Certificate) read() (*tls.Certificate, error) {
	key := filepath.Join(c.dir, "private.key")
	st, err := os.Lstat(key)
	if err != nil || !st.Mode().IsRegular() || runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return nil, errCertificate
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(c.dir, "chain.pem"), key)
	if err != nil {
		return nil, errCertificate
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !valid(leaf) {
		return nil, errCertificate
	}
	pair.Leaf = leaf
	return &pair, nil
}
func valid(leaf *x509.Certificate) bool {
	now := time.Now()
	return !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}
func (c *Certificate) reload() error {
	next, err := c.read()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed = err != nil
	if err == nil {
		c.current = next
	}
	return err
}
func (c *Certificate) Watch(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reload()
		}
	}
}
func (c *Certificate) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c.mu.RLock()
		defer c.mu.RUnlock()
		if c.current == nil || !valid(c.current.Leaf) {
			return nil, errCertificate
		}
		return c.current, nil
	}}
}
func (c *Certificate) Status() *TLSStatus {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return &TLSStatus{Expires: c.current.Leaf.NotAfter, ReloadFailed: c.failed, Expiring: time.Until(c.current.Leaf.NotAfter) < 30*24*time.Hour}
}

func Redirect(from, to string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != from {
			http.NotFound(w, r)
			return
		}
		u := url.URL{Scheme: "https", Host: to, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, u.String(), http.StatusPermanentRedirect)
	})
}
