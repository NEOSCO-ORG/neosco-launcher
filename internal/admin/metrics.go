package admin

import (
	"fmt"
	"io"
	"net/http"
	"runtime/metrics"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/telemetry"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/traffic"
)

type resources struct {
	Heap       uint64  `json:"heapBytes"`
	Goroutines int     `json:"goroutines"`
	Uptime     float64 `json:"uptimeSeconds"`
	Scrape     bool    `json:"scrape"`
}
type metricsSnapshot struct {
	Apps     []hosting.ApplicationMetrics `json:"apps"`
	Launcher *resources                   `json:"launcher,omitempty"`
	secops   traffic.SecOpsMetrics
}

func (s *Server) snapshot(u state.Identity) (metricsSnapshot, error) {
	apps, err := s.host.Metrics(u)
	if err != nil {
		return metricsSnapshot{}, err
	}
	result := metricsSnapshot{Apps: apps}
	if u.Global {
		enabled, err := s.db.ScrapeEnabled()
		if err != nil {
			return metricsSnapshot{}, err
		}
		samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/sched/goroutines:goroutines"}}
		metrics.Read(samples)
		result.Launcher = &resources{Heap: samples[0].Value.Uint64(), Goroutines: int(samples[1].Value.Uint64()), Uptime: time.Since(s.started).Seconds(), Scrape: enabled}
		if s.host != nil && s.host.Traffic != nil {
			result.secops = s.host.Traffic.SecOpsMetrics(time.Now())
		}
	}
	return result, nil
}
func (s *Server) metrics(w http.ResponseWriter, r *http.Request, v session) {
	if r.Method == "POST" {
		if !v.identity.Global {
			denied(w)
			return
		}
		var req struct{ Action, Token string }
		if !decode(w, r, &req) {
			return
		}
		if !(req.Action == "disable" && req.Token == "" || req.Action == "enable" && req.Token != "") {
			fail(w, 400, "settings", "Choose enable with a token or disable without one.")
			return
		}
		if err := s.db.SetScrapeToken(v.user, req.Token); err != nil {
			if err == state.ErrInvalid {
				fail(w, 400, "settings", "Use a random token with 32 to 128 letters, digits, underscores or hyphens.")
				return
			}
			appError(w, err)
			return
		}
		w.WriteHeader(204)
		return
	}
	result, err := s.snapshot(v.identity)
	if err != nil {
		appError(w, err)
		return
	}
	respond(w, 200, result)
}
func (s *Server) scrape(w http.ResponseWriter, r *http.Request) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || len(r.Header.Values("Authorization")) != 1 || !s.db.AllowScrape(token) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "Unauthorized", 401)
		return
	}
	data, err := s.snapshot(state.Identity{Global: true})
	if err != nil {
		http.Error(w, "Metrics unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	data.write(w)
}

func flag(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func (m metricsSnapshot) write(out io.Writer) {
	last := ""
	for _, p := range m.points() {
		if p.Name != last {
			kind := "gauge"
			if p.Counter {
				kind = "counter"
			}
			fmt.Fprintf(out, "# TYPE %s %s\n", p.Name, kind)
			last = p.Name
		}
		fmt.Fprint(out, p.Name)
		var labelParts []string
		if p.Environment != "" {
			labelParts = append(labelParts, fmt.Sprintf("environment=%q", p.Environment))
		}
		if p.App != "" {
			labelParts = append(labelParts, fmt.Sprintf("application=%q", p.App))
		}
		for _, l := range p.Labels {
			if l.Key != "" && l.Value != "" {
				labelParts = append(labelParts, fmt.Sprintf("%s=%q", l.Key, l.Value))
			}
		}
		if len(labelParts) > 0 {
			fmt.Fprintf(out, "{%s}", strings.Join(labelParts, ","))
		}
		fmt.Fprintf(out, " %g\n", p.Value)
	}
}
func (m metricsSnapshot) points() []telemetry.Point {
	points := []telemetry.Point{
		{Name: "neosco_launcher_uptime_seconds", Value: m.Launcher.Uptime},
		{Name: "neosco_launcher_heap_bytes", Value: float64(m.Launcher.Heap)},
		{Name: "neosco_launcher_goroutines", Value: float64(m.Launcher.Goroutines)},
	}
	type app = hosting.ApplicationMetrics
	for _, family := range []struct {
		name, kind string
		value      func(app) float64
	}{
		{"active", "gauge", func(a app) float64 { return flag(a.Active) }},
		{"maintenance", "gauge", func(a app) float64 { return flag(a.Maintenance) }},
		{"process_alive", "gauge", func(a app) float64 { return processGauge(a.ProcessAlive) }},
		{"http_in_flight", "gauge", func(a app) float64 { return float64(a.InFlight) }},
		{"http_requests_total", "counter", func(a app) float64 { return float64(a.Requests) }},
		{"http_client_errors_total", "counter", func(a app) float64 { return float64(a.ClientErrors) }},
		{"http_server_errors_total", "counter", func(a app) float64 { return float64(a.ServerErrors) }},
		{"http_duration_seconds_total", "counter", func(a app) float64 { return a.Seconds }},
		{"upstream_connections_new_total", "counter", func(a app) float64 { return float64(a.UpstreamNew) }},
		{"upstream_connections_reused_total", "counter", func(a app) float64 { return float64(a.UpstreamReused) }},
		{"upstream_first_bytes_total", "counter", func(a app) float64 { return float64(a.UpstreamFirstBytes) }},
		{"upstream_first_byte_seconds_total", "counter", func(a app) float64 { return a.UpstreamFirstByteSeconds }},
	} {
		name := "neosco_application_" + family.name
		for _, a := range m.Apps {
			v := family.value(a)
			if v >= 0 {
				points = append(points, telemetry.Point{Name: name, Environment: a.Environment, App: a.App, Value: v, Counter: family.kind == "counter"})
			}
		}
	}
	for _, d := range m.secops.Decisions {
		points = append(points, telemetry.Point{
			Name:        "neosco_secops_decisions_total",
			Environment: d.Environment,
			App:         d.App,
			Value:       float64(d.Count),
			Counter:     true,
			Labels: []telemetry.Label{
				{Key: "action", Value: d.Action},
				{Key: "stage", Value: d.Stage},
			},
		})
	}
	for _, r := range m.secops.RuleMatches {
		points = append(points, telemetry.Point{
			Name:    "neosco_secops_waf_rule_matches_total",
			Value:   float64(r.Count),
			Counter: true,
			Labels:  []telemetry.Label{{Key: "rule_id", Value: r.RuleID}},
		})
	}
	for _, bs := range m.secops.BotSignals {
		points = append(points, telemetry.Point{
			Name:    "neosco_secops_bot_signal_matches_total",
			Value:   float64(bs.Count),
			Counter: true,
			Labels:  []telemetry.Label{{Key: "signal_id", Value: bs.SignalID}},
		})
	}
	for _, rl := range m.secops.RateLimits {
		points = append(points, telemetry.Point{
			Name:        "neosco_secops_rate_limit_rejections_total",
			Environment: rl.Environment,
			App:         rl.App,
			Value:       float64(rl.Count),
			Counter:     true,
		})
	}
	banCounts := map[string]int{}
	for _, b := range m.secops.ActiveBans {
		banCounts[b.Environment+"/"+b.App] = b.Count
	}
	seenBanScope := map[string]bool{}
	for _, a := range m.Apps {
		key := a.Environment + "/" + a.App
		seenBanScope[key] = true
		points = append(points, telemetry.Point{
			Name:        "neosco_secops_active_bans",
			Environment: a.Environment,
			App:         a.App,
			Value:       float64(banCounts[key]),
		})
	}
	for _, b := range m.secops.ActiveBans {
		key := b.Environment + "/" + b.App
		if !seenBanScope[key] {
			points = append(points, telemetry.Point{
				Name:        "neosco_secops_active_bans",
				Environment: b.Environment,
				App:         b.App,
				Value:       float64(b.Count),
			})
		}
	}
	return points
}
func processGauge(alive *bool) float64 {
	if alive == nil {
		return -1
	}
	return flag(*alive)
}
