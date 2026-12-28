package hosting

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type routeCounters struct {
	requests      atomic.Uint64
	clientErrors  atomic.Uint64
	serverErrors  atomic.Uint64
	inFlight      atomic.Int64
	durationNanos atomic.Uint64
}

func (r *routeCounters) snapshot() totals {
	return totals{
		Requests:     r.requests.Load(),
		ClientErrors: r.clientErrors.Load(),
		ServerErrors: r.serverErrors.Load(),
		InFlight:     int(r.inFlight.Load()),
		Seconds:      float64(r.durationNanos.Load()) / float64(time.Second),
	}
}

type counters struct {
	mu   sync.RWMutex
	apps map[string]*routeCounters
}

func (c *counters) snapshot(key string) totals {
	c.mu.RLock()
	entry := c.apps[key]
	c.mu.RUnlock()
	if entry == nil {
		return totals{}
	}
	return entry.snapshot()
}

type totals struct {
	Requests     uint64  `json:"requests"`
	ClientErrors uint64  `json:"clientErrors"`
	ServerErrors uint64  `json:"serverErrors"`
	InFlight     int     `json:"inFlight"`
	Seconds      float64 `json:"seconds"`
}
type ApplicationMetrics struct {
	Environment  string `json:"environment"`
	App          string `json:"app"`
	Active       bool   `json:"active"`
	Maintenance  bool   `json:"maintenance"`
	ProcessAlive *bool  `json:"processAlive,omitempty"`
	totals
}
type measuredWriter struct {
	http.ResponseWriter
	status int
}

// Preserve ResponseController access to flushing, hijacking and deadlines.
func (w *measuredWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *measuredWriter) WriteHeader(code int) {
	if w.status == 0 && (code >= 200 || code == 101) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *measuredWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return w.ResponseWriter.Write(b)
}

// Only stable keys from resolved routes enter this map. No URL, method,
// request body or header becomes a label.
func (c *counters) begin(w http.ResponseWriter, key string) (*measuredWriter, func()) {
	start := time.Now()
	mw := &measuredWriter{ResponseWriter: w}
	c.mu.RLock()
	entry := c.apps[key]
	c.mu.RUnlock()
	if entry == nil {
		c.mu.Lock()
		if c.apps == nil {
			c.apps = map[string]*routeCounters{}
		}
		entry = c.apps[key]
		if entry == nil {
			entry = &routeCounters{}
			c.apps[key] = entry
		}
		c.mu.Unlock()
	}
	entry.inFlight.Add(1)
	return mw, func() {
		elapsed := time.Since(start)
		entry.inFlight.Add(-1)
		entry.requests.Add(1)
		if elapsed > 0 {
			entry.durationNanos.Add(uint64(elapsed))
		}
		switch mw.status / 100 {
		case 4:
			entry.clientErrors.Add(1)
		case 5:
			entry.serverErrors.Add(1)
		}
	}
}

func (h *Host) Metrics(u state.Identity) ([]ApplicationMetrics, error) {
	apps, err := h.db.Applications("")
	if err != nil {
		return nil, err
	}
	result := []ApplicationMetrics{}
	for _, a := range apps {
		if u.Role(a.Environment) == "" {
			continue
		}
		scheduled, _ := h.Scheduled(a.Environment, a.Key)
		row := ApplicationMetrics{Environment: a.Environment, App: a.Key, Active: a.Active != nil, Maintenance: a.Maintenance || scheduled}
		if a.Active != nil && a.Active.Kind == "process" {
			running := h.liveness.alive(a.Process)
			row.ProcessAlive = &running
		}
		row.totals = h.metrics.snapshot(a.Prefix())
		result = append(result, row)
	}
	return result, nil
}
