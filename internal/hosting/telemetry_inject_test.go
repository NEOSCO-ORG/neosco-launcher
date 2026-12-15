package hosting

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/telemetry"
)

func TestOTELFixture(t *testing.T) {
	if os.Args[len(os.Args)-1] != "otel-fixture" {
		return
	}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "https://collector.example.test" ||
		os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL") != "http/protobuf" ||
		os.Getenv("OTEL_SERVICE_NAME") != "neosco-lab-api" ||
		os.Getenv("OTEL_EXPORTER_OTLP_HEADERS") != "Authorization=Bearer%20fixture-token" ||
		!strings.Contains(os.Getenv("OTEL_RESOURCE_ATTRIBUTES"), "deployment.environment=lab") {
		t.Fatal("missing otel environment")
	}
	fmt.Println("otel headers", os.Getenv("OTEL_EXPORTER_OTLP_HEADERS"))
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "otel ok") })
	t.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), nil))
}

func TestProcessTelemetryInjection(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer stopAllTestProcesses(t, db)
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Health: "/", Args: []string{"-test.run=^TestOTELFixture$", "--", "otel-fixture"}}
	if err = h.Configure("owner", "lab", "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	settings := telemetry.Settings{Endpoint: "https://collector.example.test/", Token: "fixture-token", Sample: 100, Level: "info", Inject: true}
	if err = h.Telemetry.Configure(db, "owner", &settings); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "api", "start"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/api/", nil))
	if w.Code != 200 || w.Body.String() != "otel ok" {
		t.Fatal("injected process failed", w.Code, w.Body.String())
	}
	var logs string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		logs, err = h.Logs("lab", "api")
		if err == nil && strings.Contains(logs, "Bearer%20[redacted]") {
			break
		}
	}
	if err != nil || !strings.Contains(logs, "Bearer%20[redacted]") || strings.Contains(logs, "fixture-token") {
		t.Fatal("telemetry credential was not redacted from process logs", logs, err)
	}
	if err = h.Change("owner", "lab", "api", "stop"); err != nil {
		t.Fatal(err)
	}
}
