package hosting

import (
	"os"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestObservedState(t *testing.T) {
	h := &Host{}
	a := state.Application{Environment: "lab", Key: "service", Supervision: state.Supervision{Failures: 2}}
	expect := func(healthy bool, want string) {
		t.Helper()
		if got := h.Observed(a, healthy); got != want {
			t.Fatal("observed", got, "want", want)
		}
	}
	expect(false, "stopped")
	h.starting.Store(a.Prefix(), true)
	expect(false, "starting")
	h.starting.Delete(a.Prefix())
	h.failedStarts.Store(a.Prefix(), true)
	expect(false, "failed")
	p, err := identify(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	a.Active = &state.Config{Kind: "process"}
	a.Process = p
	expect(true, "running")
	h.recordProbe(a, false)
	for i := 0; i < 10; i++ {
		expect(false, "checking")
	}
	h.recordProbe(a, false)
	expect(false, "unhealthy")
	h.recordProbe(a, true)
	expect(false, "checking")
	a.Process.Started++
	expect(false, "failed")
	a.Recovery.Blocked = true
	expect(false, "crash-loop")
	a.Stopping = true
	expect(false, "stopping")
}

func TestDirectoryPrioritizesInterruptedTraffic(t *testing.T) {
	app := state.Application{Environment: "lab", Key: "worker", Active: &state.Config{Kind: "process"}}
	h := Host{Address: "127.0.0.1:8080", routes: map[string]state.Application{app.Prefix(): app}}
	check := func(want string) {
		t.Helper()
		if got := h.DirectoryStatus("lab", "worker"); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	check("Running")
	h.recordProbe(app, false)
	check("Health check failed")
	app.Maintenance = true
	h.routes[app.Prefix()] = app
	check("On hold")
	h.windows = []state.Window{{Environment: "lab", App: "worker", Waiting: true}}
	check("Awaiting readiness")
	h.paused = map[string]bool{"lab": true}
	check("Paused")
	h.paused = nil
	h.windows = nil
	delete(h.routes, app.Prefix())
	check("Stopped")
}
