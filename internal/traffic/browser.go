package traffic

import (
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func validateBrowser(s Settings) error {
	if s.InFlight < 0 || s.InFlight > 65536 || s.ReadSeconds < 1 || s.ReadSeconds > 3600 || s.HeaderBytes < 256 || s.HeaderBytes > 32768 {
		return ErrPolicy
	}
	for _, origin := range s.Origins {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.Contains(origin, "*") || u.Scheme+"://"+u.Host != origin {
			return ErrPolicy
		}
	}
	return nil
}

type concurrency struct {
	mu     sync.Mutex
	active map[string]int
}

func (c *concurrency) reserve(key string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		c.active = map[string]int{}
	}
	if limit > 0 && c.active[key] >= limit {
		return false
	}
	c.active[key]++
	return true
}
func (c *concurrency) release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.active[key] - 1
	if n <= 0 {
		delete(c.active, key)
		return
	}
	c.active[key] = n
}

type Admission struct {
	engine *Engine
	key    string
	policy *policy
	closed atomic.Bool
}

func (a *Admission) Close() {
	if a.closed.CompareAndSwap(false, true) {
		a.engine.concurrent.release(a.key)
	}
}

// Keep an upstream response from broadening a launcher-managed browser
// policy. Do not touch application cookies or authentication.
func (a *Admission) ModifyResponse(res *http.Response) error {
	for name := range res.Header {
		if a.policy.ManageCORS && strings.HasPrefix(strings.ToLower(name), "access-control-") {
			res.Header.Del(name)
		}
	}
	res.Header.Del("X-Content-Type-Options")
	if a.policy.BrowserHeaders {
		res.Header.Del("Referrer-Policy")
		res.Header.Del("X-Frame-Options")
	}
	return nil
}

func headerSize(r *http.Request) int {
	size := len(r.Host) + 8
	for k, values := range r.Header {
		for _, value := range values {
			size += len(k) + len(value) + 4
		}
	}
	return size
}
func (p *policy) prepare(w http.ResponseWriter, r *http.Request) {
	if p.BrowserHeaders {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if r.Body != nil && r.Body != http.NoBody {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(time.Duration(p.ReadSeconds) * time.Second))
	}
	if p.ManageCORS {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); len(r.Header.Values("Origin")) == 1 && slices.Contains(p.Origins, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
	}
}
func (p *policy) preflight(r *http.Request) bool {
	return p.ManageCORS && r.Method == "OPTIONS" && r.Header.Get("Access-Control-Request-Method") != ""
}
func (p *policy) permitPreflight(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Add("Vary", "Access-Control-Request-Method, Access-Control-Request-Headers")
	if w.Header().Get("Access-Control-Allow-Origin") == "" || len(r.Header.Values("Access-Control-Request-Method")) != 1 {
		return false
	}
	requested := r.Header.Get("Access-Control-Request-Method")
	if !method.MatchString(requested) || len(p.Methods) == 0 && !slices.Contains([]string{"GET", "HEAD", "POST"}, requested) {
		return false
	}
	for _, line := range r.Header.Values("Access-Control-Request-Headers") {
		for _, header := range strings.Split(line, ",") {
			if !slices.Contains([]string{"accept", "content-type", "authorization"}, strings.ToLower(strings.TrimSpace(header))) {
				return false
			}
		}
	}
	w.Header().Set("Access-Control-Allow-Methods", requested)
	w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization")
	return true
}

func (a *Admission) BypassesWindow(r *http.Request) bool {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && contains(a.policy.bypass, peer.Addr().Unmap())
}
