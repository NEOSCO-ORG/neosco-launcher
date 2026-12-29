package hosting

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestProbeModes(t *testing.T) {
	p, err := identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthy" {
			w.WriteHeader(503)
		}
	}))
	defer svc.Close()
	p.Port = svc.Listener.Addr().(*net.TCPAddr).Port
	cfg := state.Config{Kind: "process", Path: p.Executable, Health: "/healthy"}
	a := state.Application{Environment: "lab", Key: "worker", Process: p, Active: &cfg}
	if !available(a) {
		t.Fatal("legacy HTTP readiness failed")
	}
	cfg.Probe = "http"
	cfg.Health = "/bad"
	if available(a) {
		t.Fatal("accepted 503")
	}
	cfg.Probe = "tcp"
	if checkProcess(cfg) == nil {
		t.Fatal("TCP accepted HTTP path")
	}
	cfg.Health = ""
	if checkProcess(cfg) != nil || !available(a) {
		t.Fatal("listener not detected")
	}
	cfg.Probe = "process"
	if !available(a) {
		t.Fatal("worker unavailable")
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Test"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "worker", cfg, true); err != nil {
		t.Fatal(err)
	}
	if err = db.Transition("owner", a, "start"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "worker", "hold"); err != ErrAction {
		t.Fatalf("accepted traffic hold on worker: %v", err)
	}
	if err = h.UpdateRoute("owner", state.Route{Environment: "lab", App: "worker", Alias: "worker", Default: true}); err != ErrConfiguration {
		t.Fatalf("accepted worker route: %v", err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/worker/healthy", nil))
	if w.Code != 404 {
		t.Fatalf("worker was publicly routed: %d", w.Code)
	}
	events := h.Traffic.Events(state.Identity{Global: true}, "").Events
	if len(events) != 1 || events[0].Status != 404 || events[0].Action != "allowed" {
		t.Fatalf("wrong response event: %+v", events)
	}
	svc.Close()
	if !available(a) {
		t.Fatal("worker requires listener")
	}
	cfg.Probe = "tcp"
	if available(a) {
		t.Fatal("accepted closed port")
	}
	cfg.Probe = "other"
	if available(a) || checkProcess(cfg) == nil {
		t.Fatal("unknown probe accepted")
	}
	cfg.Probe = "process"
	a.Process.Started++
	if available(a) {
		t.Fatal("worker ignored identity")
	}
}
