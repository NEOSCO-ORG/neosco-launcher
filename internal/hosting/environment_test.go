package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestEnvironmentGate(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Test")
	must(err)
	h, err := New(db, "example.test")
	must(err)
	configs := map[string]state.Config{}
	for _, key := range []string{"active", "broken", "held", "idle", "omit"} {
		dir := t.TempDir()
		must(os.WriteFile(filepath.Join(dir, "index.html"), []byte(key), 0600))
		configs[key] = state.Config{Kind: "static", Path: dir}
		must(h.Configure("owner", "lab", key, configs[key], true))
		must(h.Change("owner", "lab", key, "start"))
	}
	must(h.Change("owner", "lab", "idle", "stop"))
	must(h.Change("owner", "lab", "held", "hold"))
	// The saved desired path differs from the path actually in use.
	must(h.Configure("owner", "lab", "active", configs["idle"], false))
	check := func(key string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/lab/"+key+"/", nil))
		if w.Code != status || status == 200 && w.Body.String() != key {
			t.Fatalf("%s: %d %q", key, w.Code, w.Body.String())
		}
	}
	if _, err = h.ControlEnvironment(t.Context(), "owner", "lab", "stop", false); err != ErrDowntime {
		t.Fatal("unconfirmed interruption", err)
	}
	check("active", 200)
	control := func(action string) map[string]string {
		t.Helper()
		list, err := h.ControlEnvironment(t.Context(), "owner", "lab", action, true)
		must(err)
		result := map[string]string{}
		for _, row := range list {
			result[row.App] = row.Status
		}
		return result
	}
	control("stop")
	h, err = New(db, "example.test")
	must(err)
	if !h.Paused("lab") || h.Change("owner", "lab", "idle", "start") != ErrAction {
		t.Fatal("lost gate")
	}
	check("active", 503)
	control("stop")
	must(h.Change("owner", "lab", "omit", "keep-stopped"))
	broken := filepath.Join(configs["broken"].Path, "index.html")
	must(os.Remove(broken))
	results := control("start")
	if results["active"] != "started" || results["broken"] != "start failed" || results["idle"] != "kept stopped" || results["omit"] != "kept stopped" {
		t.Fatal(results)
	}
	check("active", 200)
	check("idle", 404)
	check("held", 503)
	check("omit", 404)
	must(os.WriteFile(broken, []byte("broken"), 0600))
	if results = control("start"); results["broken"] != "started" || results["active"] != "running" {
		t.Fatal(results)
	}
	check("broken", 200)
	control("restart")
	// A launcher exit just after closing admission leaves live applications
	// in place. Reopening must forget that obsolete resume request.
	must(h.setPaused("owner", "lab", true))
	h, err = New(db, "example.test")
	must(err)
	control("start")
	must(h.Change("owner", "lab", "broken", "stop"))
	control("start")
	check("broken", 404)
	check("active", 200)
	check("idle", 404)
	check("held", 503)
}

func TestReloadPendingOnly(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Lab")
	must(err)
	h, err := New(db, "example.test")
	must(err)
	old := state.Config{Kind: "static", Path: t.TempDir()}
	next := state.Config{Kind: "static", Path: t.TempDir()}
	for _, c := range []state.Config{old, next} {
		must(os.WriteFile(filepath.Join(c.Path, "index.html"), []byte("site"), 0600))
	}
	for _, key := range []string{"changed", "held", "idle", "unchanged"} {
		must(h.Configure("owner", "lab", key, old, true))
		if key != "idle" {
			must(h.Change("owner", "lab", key, "start"))
		}
		if key == "held" {
			must(h.Change("owner", "lab", key, "hold"))
		}
		if key != "unchanged" {
			must(h.Configure("owner", "lab", key, next, false))
		}
	}
	process := state.Config{Kind: "process", Path: "local", Probe: "process"}
	must(db.ConfigureApp("owner", "lab", "serial", process, true))
	a := readApp(t, db, "lab", "serial")
	a.Active = &process
	must(db.Transition("owner", a, "start"))
	process.Args = []string{"new"}
	must(db.ConfigureApp("owner", "lab", "serial", process, false))
	result, err := h.ControlEnvironment(t.Context(), "owner", "lab", "reload", false)
	must(err)
	got := map[string]string{}
	for _, r := range result {
		got[r.App] = r.Status
	}
	if len(got) != 3 || got["changed"] != "reloaded" || got["held"] != "skipped during maintenance or stop" || got["serial"] != "requires downtime confirmation" {
		t.Fatal(result)
	}
	if h.Paused("lab") || readApp(t, db, "lab", "changed").Active.Path != next.Path || readApp(t, db, "lab", "held").Active.Path != old.Path {
		t.Fatal("unexpected bulk state")
	}
}

func TestDeleteEnvironmentClearsPausedAndWindows(t *testing.T) {
	dir := t.TempDir()
	db, err := state.Open(filepath.Join(dir, "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "temp", "Temp"); err != nil {
		t.Fatal(err)
	}
	h, err := New(db, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.ControlEnvironment(t.Context(), "owner", "temp", "stop", true); err != nil {
		t.Fatal(err)
	}
	if !h.Paused("temp") {
		t.Fatal("expected environment to be paused")
	}
	if err = h.Schedule("owner", "temp", []string{""}, time.Now().Add(time.Hour).Unix(), time.Now().Add(2*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if err = h.DeleteEnvironment("owner", "temp", true); err != nil {
		t.Fatal(err)
	}
	if h.Paused("temp") {
		t.Fatal("DeleteEnvironment left stale paused entry")
	}
	if remaining := len(h.Windows("temp")); remaining != 0 {
		t.Fatalf("DeleteEnvironment left %d stale maintenance windows", remaining)
	}
}
