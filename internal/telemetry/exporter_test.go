package telemetry

import (
	"bytes"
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
		return []Point{{"requests", "lab", "site", 42, true}, {"active", "lab", "site", 1, false}}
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
	e.apply(nil)
	if vars, _ := e.ProcessEnv("lab", "api"); vars != nil {
		t.Fatal("injection while disabled")
	}
}
