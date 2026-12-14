package hosting

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestMaintenanceWindows(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	check(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Lab")
	check(err)
	check(db.SavePolicy("owner", "lab", `{"maintenanceBypass":["192.0.2.1"],"deny":["192.0.2.3"]}`))
	h, err := New(db, "example.test")
	check(err)
	dir := t.TempDir()
	check(os.WriteFile(filepath.Join(dir, "index.html"), []byte("ready"), 0600))
	for _, key := range []string{"one", "two", "three"} {
		check(h.Configure("owner", "lab", key, state.Config{Kind: "static", Path: dir}, true))
		if key != "three" {
			check(h.Change("owner", "lab", key, "start"))
		}
	}
	get := func(app, ip string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("HEAD", "http://example.test/lab/"+app+"/", nil)
		r.RemoteAddr = "192.0.2." + ip + ":80"
		h.ServeHTTP(w, r)
		if w.Code != want || want == 503 && (w.Header().Get("Retry-After") == "" || w.Body.Len() != 0 || w.Header().Get("X-Neosco-Maintenance") != "true") {
			t.Fatal(app, w.Code, w.Header())
		}
	}
	now := time.Now()
	start, end := now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix()
	if err = h.Schedule("owner", "lab", []string{"one"}, end, start); err != state.ErrInvalid {
		t.Fatal("reversed range")
	}
	if err = h.Schedule("owner", "lab", []string{"one", "missing"}, start, end); err != state.ErrMissing {
		t.Fatal(err)
	}
	if list, err := db.Windows(); err != nil || len(list) != 0 {
		t.Fatal("partial save")
	}
	check(h.Change("owner", "lab", "two", "hold"))
	check(h.Schedule("owner", "lab", []string{""}, start, end))
	check(h.Schedule("owner", "lab", []string{"one", "two"}, start, end+3600))
	h, err = New(db, "example.test")
	check(err)
	get("one", "2", 503)
	get("one", "1", 200)
	get("one", "3", 403)
	get("two", "1", 503)
	get("three", "2", 503)
	check(h.finishDue(t.Context(), time.Unix(end, 0)))
	get("one", "2", 503)
	if held, waiting := h.Scheduled("lab", "three"); !held || !waiting {
		t.Fatal("unavailable app reopened")
	}
	check(h.finishDue(t.Context(), time.Unix(end+3600, 0)))
	get("one", "2", 200)
	get("two", "2", 503)
	list := h.Windows("lab")
	if len(list) != 1 || !list[0].Waiting {
		t.Fatal(list)
	}
	if err = h.CancelWindow("owner", "lab", list[0].ID, false); err != ErrAction {
		t.Fatal("unsafe cancel")
	}
	check(h.Change("owner", "lab", "three", "start"))
	check(h.finishDue(t.Context(), time.Unix(end+3605, 0)))
	get("three", "2", 200)
	check(h.Change("owner", "lab", "three", "stop"))
	check(h.Change("owner", "lab", "three", "hold"))
	get("three", "2", 503)
	check(h.Change("owner", "lab", "three", "resume"))
	get("three", "2", 404)
	check(h.Schedule("owner", "lab", []string{"three"}, start, end))
	check(h.CancelWindow("owner", "lab", h.Windows("lab")[0].ID, true))
	get("three", "2", 404)
}
