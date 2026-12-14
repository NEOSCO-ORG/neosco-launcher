package hosting

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestHTTPFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" || os.Args[len(os.Args)-1] != "fixture" {
		return
	}
	fmt.Println("fixture started")
	if os.Getenv("NEOSCO_DATA_DIR") != "" {
		t.Fatal("inherited private variable")
	}
	err := http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d %s %s", os.Getpid(), r.URL.RequestURI(), r.Header.Get("X-Forwarded-Prefix"))
	}))
	t.Fatal(err)
}

func TestProcessRestart(t *testing.T) {
	t.Setenv("NEOSCO_DATA_DIR", "private")
	dir := filepath.Join(t.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	envKey := ""
	for i := 0; ; i++ {
		key := "reserve" + strconv.Itoa(i)
		if i == 0 {
			key = "lab"
		}
		env, err := db.CreateEnvironment("tester", key, key)
		if err != nil {
			t.Fatal(err)
		}
		l, e := net.Listen("tcp4", target(env.Port))
		if e == nil {
			l.Close()
			envKey = key
			break
		}
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestHTTPFixture$", "--", "fixture"}, Health: "/ready"}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	change := func(action string) error { return h.Change("tester", envKey, "api", action) }
	if err = change("start"); err != nil {
		t.Fatal(err)
	}
	apps, err := db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p := apps[0].Process
	defer func() {
		if alive(p) {
			terminate(p)
		}
	}()
	check := func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/hello?x=1", nil))
		if w.Code != 200 || w.Body.String() != fmt.Sprintf("%d /hello?x=1 /%s/api", p.PID, envKey) {
			t.Fatalf("incorrect response %d %q", w.Code, w.Body.String())
		}
	}
	check()
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check()
	if err = change("start"); !errors.Is(err, ErrAction) {
		t.Fatal("duplicate start")
	}
	forged := p
	forged.Started++
	if !errors.Is(terminate(forged), ErrIdentity) || !alive(p) {
		t.Fatal("identity check failed")
	}
	logs, err := h.Logs(envKey, "api")
	if err != nil || strings.Count(logs, "fixture started") != 1 {
		t.Fatal("unexpected log")
	}
	if err = change("stop"); err != nil || alive(p) {
		t.Fatal("process did not stop", err)
	}
}
