package hosting

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestHTTPFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" || os.Args[len(os.Args)-1] != "fixture" {
		return
	}
	fmt.Println("fixture started")
	if os.Getenv("PORT") != "0" {
		if os.Getenv("APP_MODE") != "test=enabled" {
			t.Fatal("missing plain environment")
		}
		file := os.Getenv("APP_FILE")
		data, err := os.ReadFile(file)
		if err != nil || !filepath.IsAbs(file) || string(data) != "test content" {
			t.Fatal("wrong file delivery")
		}
		st, err := os.Stat(file)
		if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
			t.Fatal("incorrect file permissions")
		}
	}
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
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestHTTPFixture$", "--", "fixture"}, Health: "/ready", Parallel: true}
	cfg.Variables = map[string]string{"PORT": "invalid"}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != state.ErrInvalid {
		t.Fatal("reserved variable", err)
	}
	cfg.Variables = map[string]string{"APP_MODE": "test=enabled", "APP_FILE": "overridden"}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	deliver := true
	if err = h.SetSecret("tester", envKey, "api", "APP_FILE", "test content", false, &deliver); err != nil {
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
		files, err := filepath.Glob(filepath.Join(h.fileSlot(p.Port), "run-*", "value-*"))
		if err != nil || len(files) != 1 {
			t.Fatal("missing active credential file")
		}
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
	var logs string
	deadline := time.Now().Add(2 * time.Second)
	for {
		logs, err = h.Logs(envKey, "api")
		if err != nil || strings.Count(logs, "fixture started") == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || strings.Count(logs, "fixture started") != 1 {
		t.Fatalf("unexpected log %q (err=%v)", logs, err)
	}
	unsafe := cfg
	unsafe.Parallel = false
	if err = h.Configure("tester", envKey, "api", unsafe, false); err != nil {
		t.Fatal(err)
	}
	if err = change("reload"); err != ErrAction {
		t.Fatal("overlap without permission")
	}
	bad := cfg
	bad.Args = []string{"-test.run=^$"}
	if err = h.Configure("tester", envKey, "api", bad, false); err != nil {
		t.Fatal(err)
	}
	if err = change("reload"); err != ErrStart {
		t.Fatal("bad candidate accepted", err)
	}
	check()
	if err = h.Configure("tester", envKey, "api", cfg, false); err != nil {
		t.Fatal(err)
	}
	old := p
	done := make(chan error, 1)
	go func() { done <- change("reload") }()
switching:
	for {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
			break switching
		default:
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
			if w.Code != 200 {
				t.Errorf("interrupted traffic %d", w.Code)
			}
		}
	}
	apps, err = db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p = apps[0].Process
	if _, err = os.Stat(h.fileSlot(old.Port)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retired credential remained")
	}
	if p.Port == old.Port || p.PID == old.PID || alive(old) {
		t.Fatal("incorrect replacement")
	}
	check()
	if pending, err := db.Pending(envKey, "api"); err != nil || pending.Port != 0 {
		t.Fatal("pending cleanup", err)
	}
	if err = change("reload"); err != nil {
		t.Fatal(err)
	}
	apps, err = db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p = apps[0].Process
	if p.Port != old.Port {
		t.Fatal("did not return to primary")
	}
	check()
	if err = change("stop"); err != nil || alive(p) {
		t.Fatal("process did not stop", err)
	}
	if _, err = os.Stat(h.fileSlot(p.Port)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("credential remained after stop")
	}
	if err = change("start"); err != nil {
		t.Fatal(err)
	}
	apps, err = db.Applications(envKey)
	if err != nil || len(apps) != 1 {
		t.Fatal("restart before deletion", apps, err)
	}
	p = apps[0].Process
	if err = h.DeleteApplication("tester", envKey, "api", false); !errors.Is(err, ErrConfirmation) {
		t.Fatal("deletion without confirmation", err)
	}
	if err = h.DeleteApplication("tester", envKey, "api", true); err != nil {
		t.Fatal(err)
	}
	if alive(p) {
		t.Fatal("deleted process remained alive")
	}
	if apps, err = db.Applications(envKey); err != nil || len(apps) != 0 {
		t.Fatal("application remained after deletion", apps, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "logs", envKey, "api.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("application log remained after deletion")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/", nil))
	if w.Code != 404 {
		t.Fatal("deleted route still served", w.Code)
	}
}

func TestInterruptedCandidateCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("tester", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestHTTPFixture$", "--", "fixture"}, Health: "/ready"}
	if err = db.ConfigureApp("tester", "lab", "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, cfg.Args...)
	cmd.Env = append(os.Environ(), "HOST=127.0.0.1", "PORT=0")
	detach(cmd)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go cmd.Wait()
	defer cmd.Process.Kill()
	p, err := identify(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	p.Port = 20017
	pending := state.Application{Environment: "lab", Key: "api", Process: p}
	if err = db.StageProcess("tester", pending, "starting"); err != nil {
		t.Fatal(err)
	}
	if err = db.StageProcess("tester", pending, "spawn"); err != nil {
		t.Fatal(err)
	}
	if _, err = New(db, "example.test"); err != nil {
		t.Fatal(err)
	}
	current, err := db.Pending("lab", "api")
	if err != nil || current.Port != 0 || alive(p) {
		t.Fatal("interrupted candidate survived")
	}
}
