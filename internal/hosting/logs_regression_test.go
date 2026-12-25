package hosting

import (
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSlotLogFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" {
		return
	}
	fmt.Println("running on", os.Getenv("PORT"))
	t.Fatal(http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "up") })))
}
func TestLogsRegression(t *testing.T) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, e := state.Open(filepath.Join(t.TempDir(), "db"), "")
	must(e)
	defer db.Close()
	defer stopAllTestProcesses(t, db)
	env := startupEnv(t, db)
	h, e := New(db, "example.test")
	must(e)
	exe, e := os.Executable()
	must(e)
	cfg := state.Config{Kind: "process", Path: exe, Parallel: true, Args: []string{"-test.run=^TestSlotLogFixture$", "--"}, Health: "/"}
	must(h.Configure("tester", env, "worker", cfg, true))
	must(h.Change("tester", env, "worker", "start"))
	must(h.Restart("tester", env, "worker", false))
	after := readApp(t, db, env, "worker")
	want := fmt.Sprintf("running on %d", after.Process.Port)
	var current string
	deadline := time.Now().Add(2 * time.Second)
	for {
		current, e = h.Logs(env, "worker")
		must(e)
		if strings.Contains(current, want) || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(current, want) {
		t.Fatalf("unexpected active log %q", current)
	}
	must(h.Change("tester", env, "worker", "stop"))
	last, e := h.Logs(env, "worker")
	must(e)
	if !strings.Contains(last, want) {
		t.Errorf("latest visible line changes after stop: %q -> %q", strings.TrimSpace(current), strings.TrimSpace(last))
	}
}
