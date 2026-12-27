package hosting

import (
	"net/http"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type counters struct {
	mu   sync.Mutex
	apps map[string]*totals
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
	c.mu.Lock()
	if c.apps == nil {
		c.apps = map[string]*totals{}
	}
	entry := c.apps[key]
	if entry == nil {
		entry = &totals{}
		c.apps[key] = entry
	}
	entry.InFlight++
	c.mu.Unlock()
	return mw, func() {
		elapsed := time.Since(start).Seconds()
		c.mu.Lock()
		defer c.mu.Unlock()
		entry.InFlight--
		entry.Requests++
		entry.Seconds += elapsed
		switch mw.status / 100 {
		case 4:
			entry.ClientErrors++
		case 5:
			entry.ServerErrors++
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
		h.metrics.mu.Lock()
		if entry := h.metrics.apps[a.Prefix()]; entry != nil {
			row.totals = *entry
		}
		h.metrics.mu.Unlock()
		result = append(result, row)
	}
	return result, nil
}
