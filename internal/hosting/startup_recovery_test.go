package hosting

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestStartupRecoveryGuards(t *testing.T) {
	for _, which := range []string{"identity", "scheduled", "blocked", "delay", "slot", "full", "manual"} {
		t.Run(which, func(t *testing.T) {
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			db, err := state.Open(filepath.Join(t.TempDir(), "db"), "")
			must(err)
			defer db.Close()
			defer stopAllTestProcesses(t, db)
			env := startupEnv(t, db)
			h, err := New(db, "example.test")
			must(err)
			exe, err := os.Executable()
			must(err)
			cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestStartupFixture$", "--"}, Health: "/"}
			must(h.Configure("tester", env, "worker", cfg, true))
			mode := "restore"
			if which == "manual" {
				mode = "manual"
			}
			must(h.SetSupervision("tester", env, "worker", state.Supervision{Startup: mode, Failures: 3, Backoff: 5, Limit: 2, Crash: true}))
			must(h.Change("tester", env, "worker", "start"))
			a := readApp(t, db, env, "worker")
			original := a.Process
			if which == "identity" {
				defer terminate(original)
				a.Process.Started++
				must(db.Transition("tester", a, "test"))
			} else {
				must(terminate(original))
				waitExited(t, original)
			}
			if which == "scheduled" {
				must(h.Schedule("tester", env, []string{"worker"}, time.Now().Unix()-60, time.Now().Unix()+600))
			}
			if which == "blocked" {
				a.Recovery = state.Recovery{Attempts: 2, Blocked: true}
				must(db.SaveRecovery(a, "crash-loop"))
			}
			if which == "delay" {
				a.Recovery = state.Recovery{Attempts: 1, Due: time.Now().Unix() + 600}
				must(db.SaveRecovery(a, "retry-scheduled"))
			}
			if which == "full" {
				for i := 1; i < state.BlockSize; i++ {
					must(db.ConfigureApp("tester", env, string(rune('a'+i)), state.Config{Kind: "process", Path: exe, Health: "/"}, true))
				}
			}
			h, err = New(db, "example.test")
			must(err)
			h.ReconcileStartup(t.Context())
			if which == "manual" {
				h.supervise(t.Context(), time.Now())
				h.supervise(t.Context(), time.Now().Add(time.Minute))
			}
			b := readApp(t, db, env, "worker")
			switch which {
			case "slot", "full":
				if !alive(b.Process) {
					t.Errorf("active app not restored")
				}
				if b.Process.Port != original.Port {
					t.Errorf("port changed: %d -> %d", original.Port, b.Process.Port)
				}
				pending, e := db.Pending(env, "worker")
				must(e)
				if pending.Port != 0 {
					t.Errorf("spurious pending cleanup port=%d", pending.Port)
				}
			default:
				if alive(b.Process) {
					t.Errorf("%s: replacement started, original still live=%v, retry status now %+v", which, alive(original), b.Recovery)
				}
			}
		})
	}
}
