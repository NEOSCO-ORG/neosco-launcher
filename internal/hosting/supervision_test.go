package hosting

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestSupervisionFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" || os.Args[len(os.Args)-2] != "--" {
		return
	}
	marker := os.Args[len(os.Args)-1]
	t.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := os.Stat(marker); err == nil {
			w.WriteHeader(503)
		}
	})))
}

func TestSupervision(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	defer db.Close()
	h, err := New(db, "example.test")
	must(err)
	exe, err := os.Executable()
	must(err)
	var env string
	for n := 0; ; n++ {
		env = fmt.Sprintf("example%d", n)
		e, err := db.CreateEnvironment("tester", env, env)
		must(err)
		l, err := net.Listen("tcp4", target(e.Port))
		if err == nil {
			l.Close()
			break
		}
	}
	mark := filepath.Join(t.TempDir(), "fail")
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestSupervisionFixture$", "--", mark}, Health: "/"}
	must(h.Configure("tester", env, "service", cfg, true))
	change := func(action string) error { return h.Change("tester", env, "service", action) }
	read := func() state.Application {
		t.Helper()
		apps, err := db.Applications(env)
		must(err)
		return apps[0]
	}
	must(change("start"))
	defer func() {
		if a := read(); a.Active != nil {
			terminate(a.Process)
		}
	}()
	first := read().Process
	now := time.Now()
	tick := func(seconds int) state.Application {
		now = now.Add(time.Duration(seconds) * time.Second)
		h.supervise(t.Context(), now)
		return read()
	}
	policy := state.Supervision{Crash: true, Unhealthy: true, Failures: 2, Backoff: 5, Limit: 2}
	must(os.WriteFile(mark, nil, 0600))
	for i := 0; i < 4; i++ {
		if tick(5).Recovery != (state.Recovery{}) {
			t.Fatal("default restart")
		}
	}
	must(h.SetSupervision("tester", env, "service", policy))
	if tick(5).Recovery.Due != 0 || tick(5).Recovery.Due == 0 {
		t.Fatal("wrong unhealthy threshold")
	}
	must(os.Remove(mark))
	if a := tick(10); a.Recovery != (state.Recovery{}) || a.Process != first {
		t.Fatal("transient error restarted process")
	}
	must(change("hold"))
	must(os.WriteFile(mark, nil, 0600))
	for i := 0; i < 3; i++ {
		if tick(5).Recovery != (state.Recovery{}) {
			t.Fatal("manual hold ignored")
		}
	}
	must(os.Remove(mark))
	must(change("resume"))
	// A pending executable or an uncertain process identity must never activate.
	pending := cfg
	pending.Args = []string{"-test.run=^$"}
	must(h.Configure("tester", env, "service", pending, false))
	must(terminate(first))
	deadline := time.Now().Add(3 * time.Second)
	for !exited(first) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !exited(first) {
		t.Fatal("could not establish process exit")
	}
	if tick(5).Recovery != (state.Recovery{}) {
		t.Fatal("pending change activated")
	}
	must(h.Configure("tester", env, "service", cfg, false))
	a := tick(5)
	if a.Recovery.Due != now.Unix()+5 {
		t.Fatal("expected scheduled recovery", a.Recovery)
	}
	h, err = New(db, "example.test")
	must(err)
	if tick(4).Process != first {
		t.Fatal("delay lost")
	}
	a = tick(1)
	if a.Process == first || a.Process.Port != first.Port || !available(a) || a.Recovery.Attempts != 1 {
		t.Fatal("recovery failed", a.Recovery)
	}
	second := a.Process
	if tick(5).Process != second {
		t.Fatal("duplicate start")
	}
	must(terminate(second))
	deadline = time.Now().Add(3 * time.Second)
	for !exited(second) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tick(5).Recovery.Due != now.Unix()+10 {
		t.Fatal("backoff did not double")
	}
	a = tick(10)
	if a.Process == second || !available(a) || a.Recovery.Attempts != 2 {
		t.Fatal("second restart failed")
	}
	must(os.WriteFile(mark, nil, 0600))
	tick(5)
	if !tick(5).Recovery.Blocked {
		t.Fatal("limit ignored")
	}
	h, err = New(db, "example.test")
	must(err)
	if b := tick(600); b.Process != a.Process || !b.Recovery.Blocked {
		t.Fatal("loop state lost")
	}
	must(os.Remove(mark))
	tick(5)
	if tick(300).Recovery != (state.Recovery{}) {
		t.Fatal("stable budget not reset")
	}
	// A verified unhealthy process is stopped before replacement. Remove the
	// marker on exit to let the next process pass readiness.
	must(os.WriteFile(mark, nil, 0600))
	tick(5)
	tick(5)
	removed := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(4 * time.Second)
		for alive(a.Process) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		removed <- os.Remove(mark)
	}()
	b := tick(5)
	must(<-removed)
	if b.Process == a.Process || !available(b) {
		t.Fatal("unhealthy recovery failed", b.Recovery)
	}
	watch := state.Supervision{MemoryMiB: 1, MemorySeconds: 10, Backoff: 5, Failures: 2, Limit: 1}
	must(h.SetSupervision("tester", env, "service", watch))
	tick(5)
	tick(5)
	if a := tick(5); a.Process != b.Process || a.Recovery != (state.Recovery{}) {
		t.Fatal("alert-only policy restarted service")
	}
	checkMemory := func(open bool) {
		t.Helper()
		list, err := db.Incidents(state.Identity{Global: true})
		must(err)
		for _, i := range list {
			if i.Reason == b.MemoryIncident().Reason && i.Environment == env && i.App == "service" && (i.Resolved == 0) == open {
				return
			}
		}
		t.Fatal("missing memory incident transition", list)
	}
	checkMemory(true)
	watch.MemoryRestart = true
	must(h.SetSupervision("tester", env, "service", watch))
	tick(5)
	tick(5)
	if tick(5).Recovery.Due == 0 {
		t.Fatal("no scheduled restart")
	}
	c := tick(5)
	if c.Process == b.Process || c.Recovery.Attempts != 1 || !available(c) {
		t.Fatal("did not restart high memory process")
	}
	watch.MemoryMiB = 1048576
	must(h.SetSupervision("tester", env, "service", watch))
	tick(5)
	checkMemory(false)
	must(h.SetSupervision("tester", env, "service", policy))
	// Simulate engine loss between persisting a stop and sending a signal.
	must(db.BeginStop("tester", read()))
	h, err = New(db, "example.test")
	must(err)
	if a := tick(600); !a.Stopping || !alive(a.Process) || h.Healthy(a) || change("reload") != ErrAction {
		t.Fatal("lost outstanding stop")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+env+"/service/", nil))
	if w.Code != 503 {
		t.Fatal("stopping process still public", w.Code)
	}
	must(change("stop"))
	if a := tick(600); a.Active != nil || a.Recovery != (state.Recovery{}) {
		t.Fatal("manual stop lost")
	}
	// A stop interrupted after the signal can finish on the next boot.
	must(change("start"))
	a = read()
	must(db.BeginStop("tester", a))
	must(terminate(a.Process))
	if got := tick(600); !got.Stopping || got.Recovery.Due != 0 {
		t.Fatal("treated operator stop as a crash")
	}
	h, err = New(db, "example.test")
	must(err)
	if got := tick(600); got.Active != nil || got.Stopping || got.Process.PID != 0 {
		t.Fatal("stop did not finish")
	}
}
