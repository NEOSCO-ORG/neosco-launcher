package hosting

import (
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestSlowFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" {
		return
	}
	if ms, _ := strconv.Atoi(os.Getenv("TEST_START_DELAY_MS")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if ms, _ := strconv.Atoi(os.Getenv("TEST_STOP_DELAY_MS")); ms > 0 {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			<-sig
			time.Sleep(time.Duration(ms) * time.Millisecond)
			os.Exit(0)
		}()
	}
	err := http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, os.Getpid())
	}))
	t.Fatal(err)
}

func BenchmarkReconcileStartup(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		db, err := state.Open(filepath.Join(b.TempDir(), "data"), "")
		if err != nil {
			b.Fatal(err)
		}
		e, err := db.CreateEnvironment("tester", "bench", "bench")
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		h, err := New(db, "example.test")
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		const count = 6
		for i := range count {
			key := fmt.Sprintf("svc%d", i)
			cfg := state.Config{
				Kind:      "process",
				Path:      exe,
				Args:      []string{"-test.run=^TestSlowFixture$", "--"},
				Health:    "/",
				Variables: map[string]string{"TEST_START_DELAY_MS": "300"},
			}
			if err := h.Configure("tester", e.Key, key, cfg, true); err != nil {
				db.Close()
				b.Fatal(err)
			}
			if err := h.SetSupervision("tester", e.Key, key, state.Supervision{Startup: "always", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
				db.Close()
				b.Fatal(err)
			}
		}
		b.StartTimer()
		h.ReconcileStartup(b.Context())
		b.StopTimer()

		apps, err := db.Applications(e.Key)
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		for _, a := range apps {
			if !alive(a.Process) {
				b.Fatalf("app %s did not start", a.Key)
			}
			_ = terminate(a.Process)
		}
		db.Close()
	}
}

func BenchmarkStopAll(b *testing.B) {
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		db, err := state.Open(filepath.Join(b.TempDir(), "data"), "")
		if err != nil {
			b.Fatal(err)
		}
		e, err := db.CreateEnvironment("tester", "bench", "bench")
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		h, err := New(db, "example.test")
		if err != nil {
			db.Close()
			b.Fatal(err)
		}
		const count = 4
		for i := range count {
			key := fmt.Sprintf("svc%d", i)
			cfg := state.Config{
				Kind:      "process",
				Path:      exe,
				Args:      []string{"-test.run=^TestSlowFixture$", "--"},
				Health:    "/",
				Variables: map[string]string{"TEST_STOP_DELAY_MS": "350"},
			}
			if err := h.Configure("tester", e.Key, key, cfg, true); err != nil {
				db.Close()
				b.Fatal(err)
			}
			if err := h.Change("tester", e.Key, key, "start"); err != nil {
				db.Close()
				b.Fatal(err)
			}
		}
		b.StartTimer()
		summary, err := h.StopAll(b.Context(), "tester")
		b.StopTimer()
		if err != nil || summary.Stopped != count || summary.Failed != 0 {
			db.Close()
			b.Fatalf("StopAll failed: summary=%+v err=%v", summary, err)
		}
		db.Close()
	}
}
