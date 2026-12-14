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
