package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	metrics "go.opentelemetry.io/proto/otlp/metrics/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

func TestCollector(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	secret, marker := rand.Text(), rand.Text()
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "Bearer "+secret || r.Header.Get("Content-Type") != "application/x-protobuf" || bytes.Contains(body, []byte(marker)) || bytes.Contains(body, []byte(secret)) {
			t.Error("unexpected export")
			return
		}
		switch r.URL.Path {
		case "/v1/metrics":
			var data metrics.MetricsData
			if proto.Unmarshal(body, &data) != nil || len(data.ResourceMetrics) != 1 {
				t.Error("metrics")
				return
			}
			points := data.ResourceMetrics[0].ScopeMetrics[0].Metrics
			if len(points) != 2 || points[0].GetSum().DataPoints[0].GetAsDouble() != 42 || points[1].GetGauge().DataPoints[0].GetAsDouble() != 1 {
				t.Error("metric values")
			}
		case "/v1/traces":
			var data trace.TracesData
			if proto.Unmarshal(body, &data) != nil || len(data.ResourceSpans) != 1 {
				t.Error("traces")
				return
			}
			spans := data.ResourceSpans[0].ScopeSpans[0].Spans
			if len(spans) != 2 || spans[0].Name != "http.request" || spans[0].Status.GetCode() != trace.Status_STATUS_CODE_ERROR || len(spans[0].TraceId) != 16 || spans[1].Name != "deployment" {
				t.Error("trace sampling")
			}
		case "/v1/logs":
			var data logs.LogsData
			if proto.Unmarshal(body, &data) != nil || len(data.ResourceLogs) != 1 {
				t.Error("logs")
				return
			}
			records := data.ResourceLogs[0].ScopeLogs[0].LogRecords
			if len(records) != 1 || records[0].SeverityText != "ERROR" || records[0].Body.GetStringValue() != "http.request" {
				t.Error("log filter")
			}
		default:
			t.Error("unexpected path")
		}
	}))
	defer server.Close()
	points := func() []Point {
		return []Point{
			{Name: "requests", Environment: "lab", App: "site", Value: 42, Counter: true},
			{Name: "active", Environment: "lab", App: "site", Value: 1, Counter: false},
		}
	}
	var e Exporter
	e.Load(db)
	e.flush(t.Context(), server.Client().Transport, points)
	if calls.Load() != 0 || e.Status().State != "off" {
		t.Fatal("export active by default")
	}
	c := Settings{Endpoint: server.URL, Token: secret, Level: "error"}
	if err = e.Configure(db, "owner", &c); err != nil {
		t.Fatal(err)
	}
	if err = db.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	var reloaded Exporter
	reloaded.Load(db)
	status, _ := json.Marshal(reloaded.Status())
	if !reloaded.Status().Enabled || strings.Contains(string(status), secret) || strings.Contains(string(status), server.URL) {
		t.Fatal("status")
	}
	headers := http.Header{"Baggage": {marker}, "Cookie": {marker}, "Tracestate": {marker}, "Authorization": {marker}}
	reloaded.Start("http.request", "lab", "site", headers).End(200, false)
	reloaded.Start("http.request", "lab", "site", headers).End(503, true)
	reloaded.Start("deployment", "lab", "site", nil).End(0, false)
	reloaded.Start("not.registered", "lab", "site", nil).End(0, false)
	if headers.Get("Baggage") != "" || headers.Get("Tracestate") != "" || headers.Get("Cookie") != marker {
		t.Fatal("propagation")
	}
	reloaded.flush(t.Context(), server.Client().Transport, points)
	if calls.Load() != 3 || reloaded.Status().State != "accepted" {
		t.Fatal("not accepted")
	}
	if err = reloaded.Configure(db, "owner", nil); err != nil {
		t.Fatal(err)
	}
	e.Load(db)
	if e.Status().Enabled {
		t.Fatal("still enabled")
	}
}

func TestBackpressureParentAndReplacement(t *testing.T) {
	const traceID = "1234567890abcdef1234567890abcdef"
	const parent = "00-" + traceID + "-1234567890abcdef-01"
	var e Exporter
	c := Settings{Endpoint: "https://example.test", Level: "info", Sample: 100}
	e.apply(&c)
	h := http.Header{"Traceparent": {parent}}
	old := e.Start("http.request", "lab", "app", h)
	if strings.Contains(h.Get("Traceparent"), traceID) {
		t.Fatal("inherited untrusted parent")
	}
	c.TrustParent = true
	e.apply(&c)
	old.End(200, false)
	if len(e.queue) != 0 {
		t.Fatal("crossed configuration boundary")
	}
	h.Set("Traceparent", parent)
	e.Start("http.request", "lab", "app", h).End(200, false)
	if !strings.Contains(h.Get("Traceparent"), traceID) || h.Get("Traceparent") == parent || len(e.queue[0].parent) != 8 {
		t.Fatal("parent link")
	}
	for range 1100 {
		e.Start("database.query", "lab", "", nil).End(0, false)
	}
	if e.Status().Dropped != 77 || len(e.queue) != 1024 {
		t.Fatal("queue bound")
	}
	e.apply(nil)
	if len(e.queue) != 0 {
		t.Fatal("retained queue")
	}
	if accepted([]byte{10, 2, 8, 1}) || accepted([]byte{0xff}) || !accepted(nil) {
		t.Fatal("partial success")
	}
}

func TestCollectorFailureDoesNotBlockRequests(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		w.WriteHeader(503)
	}))
	defer server.Close()
	defer close(release)
	var e Exporter
	e.apply(&Settings{Endpoint: server.URL, Level: "info"})
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.flush(t.Context(), server.Client().Transport, func() []Point { return []Point{{Name: "test"}} })
	}()
	select {
	case <-arrived:
	case <-time.After(3 * time.Second):
		t.Fatal("no request")
	}
	e.Start("deployment", "lab", "site", nil).End(0, false)
	e.apply(nil)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("disable did not cancel delivery")
	}
	if e.Status().State != "off" {
		t.Fatal("stale exporter changed state")
	}
}

func TestProcessTelemetryEnvironment(t *testing.T) {
	var e Exporter
	c := Settings{Endpoint: "https://collector.example.test/", Token: "collector-token", Sample: 25, Level: "info", Inject: true}
	e.apply(&c)
	vars, secret := e.ProcessEnv("lab", "api")
	if secret != "collector-token" || len(vars) != 5 {
		t.Fatal("process environment", vars, secret)
	}
	joined := strings.Join(vars, "\n")
	for _, part := range []string{
		"OTEL_SERVICE_NAME=neosco-lab-api",
		"OTEL_EXPORTER_OTLP_ENDPOINT=https://collector.example.test",
		"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
		"OTEL_RESOURCE_ATTRIBUTES=service.namespace=neosco-launcher,deployment.environment=lab",
		"OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20collector-token",
	} {
		if !strings.Contains(joined, part) {
			t.Fatal("missing process variable", part, joined)
		}
	}
	if !e.Status().Inject {
		t.Fatal("inject not reported")
	}
	if vars, _ := e.ProcessEnv("Lab", "api"); vars != nil {
		t.Fatal("unsafe keys accepted")
	}
	c.Inject = false
	e.apply(&c)
	if vars, secret := e.ProcessEnv("lab", "api"); vars != nil || secret != "" {
		t.Fatal("injection without opt-in")
	}
	c.Inject = true
	c.Auth = "basic"
	c.Token = "info@example.test:token"
	e.apply(&c)
	vars, _ = e.ProcessEnv("lab", "api")
	if !strings.Contains(strings.Join(vars, "\n"), "Authorization=Basic%20aW5mb0BleGFtcGxlLnRlc3Q6dG9rZW4%3D") {
		t.Fatal("basic process headers", vars)
	}
	if status := e.Status(); status.Auth != "basic" || status.Rum {
		t.Fatal("unexpected status", status)
	}
	e.apply(nil)
	if vars, _ := e.ProcessEnv("lab", "api"); vars != nil {
		t.Fatal("injection while disabled")
	}
}

func TestAuthorizationModesAndCollectorResponses(t *testing.T) {
	if (Settings{Endpoint: "https://example.test", Auth: "digest"}).Valid() {
		t.Fatal("unsupported auth mode accepted")
	}
	for _, tc := range []struct{ auth, token, want string }{
		{"", "token", "Bearer token"},
		{"bearer", "Bearer token", "Bearer token"},
		{"basic", "aW5mb0BleGFtcGxlLnRlc3Q6dG9rZW4=", "Basic aW5mb0BleGFtcGxlLnRlc3Q6dG9rZW4="},
		{"basic", "user:password", "Basic dXNlcjpwYXNzd29yZA=="},
		{"basic", "Basic dXNlcjpwYXNzd29yZA==", "Basic dXNlcjpwYXNzd29yZA=="},
	} {
		got := (Settings{Auth: tc.auth, Token: tc.token}).authorization()
		if got != tc.want {
			t.Fatal("authorization", tc, got)
		}
	}
	var e Exporter
	c := Settings{Endpoint: "https://collector.example.test/api/org", Token: "user:password", Auth: "basic", Level: "info", Rum: true}
	e.apply(&c)
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("Authorization") != "Basic dXNlcjpwYXNzd29yZA==" {
			t.Error("wrong authorization", r.Header.Get("Authorization"))
		}
		if r.URL.Path == "/api/org/v1/metrics" {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/api/org/v1/logs" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"accepted":true}`))
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	c.Endpoint = server.URL + "/api/org"
	e.apply(&c)
	e.flush(t.Context(), server.Client().Transport, func() []Point { return []Point{{Name: "test"}} })
	if status := e.Status(); status.State != "failed" || status.Message != "metrics: HTTP 503" {
		t.Fatal("failure status", status)
	}
	if len(paths) != 1 || paths[0] != "/api/org/v1/metrics" {
		t.Fatal("unexpected calls after failure", paths)
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/api/org/v1/logs" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accepted":true}`))
			return
		}
		w.WriteHeader(200)
	})
	e.flush(t.Context(), server.Client().Transport, func() []Point { return []Point{{Name: "test"}} })
	if status := e.Status(); status.State != "accepted" || status.Message != "" {
		t.Fatal("2xx response rejected", status)
	}
}

func TestBrowserRUMQueueAndSignals(t *testing.T) {
	var e Exporter
	c := Settings{Endpoint: "https://collector.example.test", Level: "error", Rum: false}
	e.apply(&c)
	if err := e.AddBrowser(BrowserBatch{Session: "session-123", Events: []BrowserEvent{{Kind: "pageview", Name: "/neosco-launcher/environments"}}}); err != nil {
		t.Fatal(err)
	}
	if len(e.rumQueue) != 0 {
		t.Fatal("queued RUM while disabled")
	}
	c.Rum = true
	e.apply(&c)
	for _, bad := range []BrowserBatch{
		{Session: "short", Events: []BrowserEvent{{Kind: "pageview", Name: "/"}}},
		{Session: "session-123", Events: []BrowserEvent{{Kind: "bad", Name: "/"}}},
		{Session: "session-123", Events: []BrowserEvent{{Kind: "pageview", Name: "/ bad"}}},
		{Session: "session-123", Events: []BrowserEvent{{Kind: "request", Name: "/api", Detail: "GET;DROP"}}},
		{Session: "session-123", Events: []BrowserEvent{{Kind: "web_vital", Name: "lcp", Status: 999}}},
	} {
		if err := e.AddBrowser(bad); err != ErrBrowser {
			t.Fatal("invalid RUM accepted", bad, err)
		}
	}
	if err := e.AddBrowser(BrowserBatch{Session: "session-123", Events: []BrowserEvent{
		{Kind: "pageview", Name: "/neosco-launcher/environments"},
		{Kind: "web_vital", Name: "lcp", Value: 12.5},
		{Kind: "request", Name: "/neosco-launcher/api/v1/overview", Detail: "POST", DurationMS: 1200, Status: 500},
		{Kind: "error", Name: "/neosco-launcher/environments", Detail: "TypeError"},
	}}); err != nil {
		t.Fatal(err)
	}
	var traces, logsSeen int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/traces":
			var data trace.TracesData
			if proto.Unmarshal(body, &data) != nil || len(data.ResourceSpans) != 1 {
				t.Error("browser trace resource")
				return
			}
			spans := data.ResourceSpans[0].ScopeSpans[0].Spans
			if len(spans) != 4 || spans[0].Name != "rum.pageview" || spans[2].Status.GetCode() != trace.Status_STATUS_CODE_ERROR {
				t.Error("browser trace spans", spans)
				return
			}
			foundService := false
			for _, attr := range data.ResourceSpans[0].Resource.Attributes {
				if attr.Key == "service.name" && attr.Value.GetStringValue() == "neosco-launcher-browser" {
					foundService = true
				}
			}
			if !foundService {
				t.Error("browser service resource missing")
			}
			traces++
		case "/v1/logs":
			var data logs.LogsData
			if proto.Unmarshal(body, &data) != nil || len(data.ResourceLogs) != 1 {
				t.Error("browser error logs")
				return
			}
			records := data.ResourceLogs[0].ScopeLogs[0].LogRecords
			if len(records) != 2 || records[0].SeverityText != "ERROR" || records[1].Body.GetStringValue() != "rum.error" {
				t.Error("browser log records", records)
				return
			}
			logsSeen++
		default:
			t.Error("unexpected path", r.URL.Path)
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	c.Endpoint = server.URL
	e.apply(&c)
	if err := e.AddBrowser(BrowserBatch{Session: "session-123", Events: []BrowserEvent{
		{Kind: "pageview", Name: "/neosco-launcher/environments"},
		{Kind: "web_vital", Name: "lcp", Value: 12.5},
		{Kind: "request", Name: "/neosco-launcher/api/v1/overview", Detail: "POST", DurationMS: 1200, Status: 500},
		{Kind: "error", Name: "/neosco-launcher/environments", Detail: "TypeError"},
	}}); err != nil {
		t.Fatal(err)
	}
	e.flush(t.Context(), server.Client().Transport, func() []Point { return nil })
	if traces != 1 || logsSeen != 1 || e.Status().State != "accepted" {
		t.Fatal("RUM flush", traces, logsSeen, e.Status())
	}
}

func TestSavedCollectorProbe(t *testing.T) {
	token := rand.Text()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/private/v1/metrics" {
			t.Error("unexpected request")
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer server.Close()
	e := new(Exporter)
	e.apply(&Settings{Endpoint: server.URL + "/private", Token: token, Level: "info"})
	defer e.apply(nil)
	e.Start("deployment", "lab", "site", nil).End(200, false)
	if err := e.Test(t.Context(), server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if e.Status().State != "pending" || len(e.queue) != 1 {
		t.Fatal("test consumed production events")
	}
}

func TestSecurityLogsAndQueueOverflow(t *testing.T) {
	var gotMetrics *metrics.MetricsData
	var gotLogs *logs.LogsData
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("192.0.2.99")) || bytes.Contains(body, []byte("secret-query-val")) {
			t.Error("sensitive data leaked in OTLP payload")
		}
		switch r.URL.Path {
		case "/v1/metrics":
			var data metrics.MetricsData
			if err := proto.Unmarshal(body, &data); err != nil {
				t.Error(err)
				return
			}
			gotMetrics = &data
		case "/v1/logs":
			var data logs.LogsData
			if err := proto.Unmarshal(body, &data); err != nil {
				t.Error(err)
				return
			}
			gotLogs = &data
		}
		w.WriteHeader(200)
	}))
	defer server.Close()

	var e Exporter
	e.apply(&Settings{Endpoint: server.URL, Level: "error"})
	e.RecordSecurity(SecurityEvent{
		At:          time.Now(),
		Environment: "lab",
		App:         "site",
		Action:      "blocked",
		Stage:       "waf",
		Reason:      "WAF block",
		ClientHash:  "a1b2c3d4e5f60708",
		Method:      "POST",
		Path:        "/api/items?token=secret-query-val#frag",
		Host:        "example.test",
		Status:      403,
		Country:     "CA",
		Score:       5,
		Threshold:   5,
		Matches:     []SecurityMatch{{ID: "sql-union", Score: 5, Target: "query"}},
	})
	e.RecordSecurity(SecurityEvent{
		At:          time.Now(),
		Environment: "lab",
		App:         "site",
		Action:      "detected",
		Stage:       "waf",
		Reason:      "WAF match",
		ClientHash:  "a1b2c3d4e5f60708",
		Method:      "GET",
		Path:        "/search",
		Host:        "example.test",
		Status:      200,
		Country:     "CA",
		Score:       5,
		Threshold:   5,
		Matches:     []SecurityMatch{{ID: "script-element", Score: 5, Target: "path"}},
	})
	// Allowed events must not be queued as security logs.
	e.RecordSecurity(SecurityEvent{Environment: "lab", App: "site", Action: "allowed"})

	e.flush(t.Context(), server.Client().Transport, func() []Point {
		return []Point{
			{
				Name:        "neosco_secops_decisions_total",
				Environment: "lab",
				App:         "site",
				Value:       2,
				Counter:     true,
				Labels:      []Label{{Key: "action", Value: "blocked"}, {Key: "stage", Value: "waf"}},
			},
			{
				Name:    "neosco_secops_waf_rule_matches_total",
				Value:   1,
				Counter: true,
				Labels:  []Label{{Key: "rule_id", Value: "sql-union"}},
			},
		}
	})
	if e.Status().State != "accepted" {
		t.Fatalf("expected accepted flush, got %+v", e.Status())
	}
	if gotMetrics == nil || len(gotMetrics.ResourceMetrics) != 1 || len(gotMetrics.ResourceMetrics[0].ScopeMetrics[0].Metrics) != 2 {
		t.Fatalf("unexpected OTLP metrics: %+v", gotMetrics)
	}
	if gotLogs == nil || len(gotLogs.ResourceLogs) != 1 {
		t.Fatalf("expected OTLP logs, got %+v", gotLogs)
	}
	records := gotLogs.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(records) != 2 {
		t.Fatalf("expected 2 security log records (blocked + detected), got %d", len(records))
	}
	attrMap := map[string]string{}
	var hasMatches, hasRuleIDs bool
	for _, kv := range records[0].Attributes {
		switch v := kv.Value.Value.(type) {
		case *common.AnyValue_StringValue:
			attrMap[kv.Key] = v.StringValue
		case *common.AnyValue_ArrayValue:
			if kv.Key == "security.matches" && len(v.ArrayValue.Values) == 1 && v.ArrayValue.Values[0].GetStringValue() == "sql-union:query" {
				hasMatches = true
			}
			if kv.Key == "security.rule_ids" && len(v.ArrayValue.Values) == 1 && v.ArrayValue.Values[0].GetStringValue() == "sql-union" {
				hasRuleIDs = true
			}
		}
	}
	for k, want := range map[string]string{
		"environment":          "lab",
		"application":          "site",
		"security.action":      "blocked",
		"security.stage":       "waf",
		"security.reason":      "WAF block",
		"security.client_hash": "a1b2c3d4e5f60708",
		"http.request.method":  "POST",
		"url.path":             "/api/items",
		"server.address":       "example.test",
		"geo.country":          "CA",
	} {
		if attrMap[k] != want {
			t.Fatalf("attribute %s = %q, want %q", k, attrMap[k], want)
		}
	}
	if !hasMatches || !hasRuleIDs {
		t.Fatalf("missing security.matches or security.rule_ids in %+v", records[0].Attributes)
	}

	// Queue overflow test: enqueue 1,100 events without flushing.
	for range securityQueueLimit + 76 {
		e.RecordSecurity(SecurityEvent{Environment: "lab", App: "site", Action: "blocked", Reason: "WAF block"})
	}
	if e.Status().Dropped != 76 || len(e.secQueue) != securityQueueLimit {
		t.Fatalf("expected 76 dropped and queue len %d, got dropped=%d len=%d", securityQueueLimit, e.Status().Dropped, len(e.secQueue))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSecurityChallengedLogAndBoundedRetry(t *testing.T) {
	// 1. Challenged events are exported with WARN severity and status code, and survive a transient timeout.
	var (
		failLogs = true
		gotLogs  *logs.LogsData
	)
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/logs" {
			if failLogs {
				return nil, context.DeadlineExceeded
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			var data logs.LogsData
			if err := proto.Unmarshal(body, &data); err != nil {
				return nil, err
			}
			gotLogs = &data
		}
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/x-protobuf"}},
			Body:       io.NopCloser(bytes.NewReader(nil)),
		}, nil
	})

	var e Exporter
	e.apply(&Settings{Endpoint: "https://collector.example.test", Level: "error"})
	e.RecordSecurity(SecurityEvent{
		At:          time.Now(),
		Environment: "lab",
		App:         "site",
		Action:      "challenged",
		Stage:       "bot",
		Reason:      "bot challenge",
		ClientHash:  "0011223344556677",
		Method:      "GET",
		Path:        "/docs",
		Status:      429,
	})

	// First flush times out -> event is requeued, Dropped remains 0.
	e.flush(t.Context(), transport, func() []Point { return nil })
	if e.Status().State != "failed" {
		t.Fatalf("expected failed flush on timeout, got %+v", e.Status())
	}
	if e.Status().Dropped != 0 || len(e.secQueue) != 1 {
		t.Fatalf("expected 1 requeued event and 0 dropped, got len=%d dropped=%d", len(e.secQueue), e.Status().Dropped)
	}

	// Second flush succeeds -> event delivered with WARN severity and status 429.
	failLogs = false
	e.flush(t.Context(), transport, func() []Point { return nil })
	if e.Status().State != "accepted" || e.Status().Dropped != 0 || len(e.secQueue) != 0 {
		t.Fatalf("expected accepted retry with 0 dropped and empty queue, got status=%+v len=%d", e.Status(), len(e.secQueue))
	}
	if gotLogs == nil || len(gotLogs.ResourceLogs) != 1 || len(gotLogs.ResourceLogs[0].ScopeLogs[0].LogRecords) != 1 {
		t.Fatalf("expected 1 security.challenged log record, got %+v", gotLogs)
	}
	rec := gotLogs.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if rec.Body.GetStringValue() != "security.challenged" || rec.SeverityText != "WARN" || rec.SeverityNumber != logs.SeverityNumber_SEVERITY_NUMBER_WARN {
		t.Fatalf("unexpected log record: body=%q sev=%s/%v", rec.Body.GetStringValue(), rec.SeverityText, rec.SeverityNumber)
	}
	var gotStatus int64
	for _, kv := range rec.Attributes {
		if kv.Key == "http.response.status_code" {
			gotStatus = kv.Value.GetIntValue()
		}
	}
	if gotStatus != 429 {
		t.Fatalf("expected http.response.status_code=429, got %d", gotStatus)
	}

	// 2. Exhausting securityMaxRetries drops the batch and increments Dropped by the exact count.
	failLogs = true
	for range 5 {
		e.RecordSecurity(SecurityEvent{Environment: "lab", App: "site", Action: "challenged", Reason: "rate challenge", Status: 429})
	}
	for attempt := range securityMaxRetries {
		e.flush(t.Context(), transport, func() []Point { return nil })
		if e.Status().Dropped != 0 || len(e.secQueue) != 5 {
			t.Fatalf("attempt %d: expected 5 requeued and 0 dropped, got len=%d dropped=%d", attempt+1, len(e.secQueue), e.Status().Dropped)
		}
	}
	// Final failing flush exhausts retries.
	e.flush(t.Context(), transport, func() []Point { return nil })
	if e.Status().Dropped != 5 || len(e.secQueue) != 0 {
		t.Fatalf("expected 5 dropped after exhausting retries, got len=%d dropped=%d", len(e.secQueue), e.Status().Dropped)
	}

	// 3. Requeue capacity cap: 600 failed events + 500 concurrent new events -> 1024 queued, 76 evicted and added to Dropped.
	var eCap Exporter
	eCap.apply(&Settings{Endpoint: "https://collector.example.test", Level: "error"})
	for range 600 {
		eCap.RecordSecurity(SecurityEvent{Environment: "lab", App: "site", Action: "blocked", Reason: "WAF block", Status: 403})
	}
	overflowTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/logs" {
			for range 500 {
				eCap.RecordSecurity(SecurityEvent{Environment: "lab", App: "site", Action: "challenged", Reason: "bot challenge", Status: 429})
			}
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})
	eCap.flush(t.Context(), overflowTransport, func() []Point { return nil })
	if len(eCap.secQueue) != securityQueueLimit || eCap.Status().Dropped != 76 {
		t.Fatalf("expected queue len %d and dropped 76 on requeue overflow, got len=%d dropped=%d", securityQueueLimit, len(eCap.secQueue), eCap.Status().Dropped)
	}
}
