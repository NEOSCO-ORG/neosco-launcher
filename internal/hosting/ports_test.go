package hosting

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDedicatedListener(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "db"), "")
	check(err)
	defer db.Close()
	_, err = db.CreateEnvironment("owner", "lab", "Lab")
	check(err)
	check(db.SavePolicy("owner", "lab/one", `{"paths":["prefix:/hidden"]}`))
	h, err := New(db, "example.test")
	check(err)
	defer func() { h.ClosePorts() }()
	for _, key := range []string{"one", "two"} {
		dir := t.TempDir()
		check(os.WriteFile(filepath.Join(dir, "index.html"), []byte(key), 0600))
		check(h.Configure("owner", "lab", key, state.Config{Kind: "static", Path: dir}, true))
		check(h.Change("owner", "lab", key, "start"))
	}
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		return l
	}
	slot := reserve()
	r := h.Route("lab", "one")
	r.Port = slot.Addr().(*net.TCPAddr).Port
	check(slot.Close())
	check(h.UpdateRoute("owner", r))
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(path, host string, status int, want string) {
		t.Helper()
		req, err := http.NewRequest("GET", "http://"+target(r.Port)+path, nil)
		check(err)
		if host != "" {
			req.Host = host
		}
		res, err := client.Do(req)
		check(err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		check(err)
		if status != res.StatusCode || !strings.Contains(string(data), want) {
			t.Fatalf("unexpected %d %q", res.StatusCode, data)
		}
	}
	get("/", "", 200, "one")
	get("/hidden", "", 403, "")
	get("/runtime-config.json", "", 200, `"basePath":"/"`)
	get("/lab/two/", "", 404, "")
	get("/neosco-launcher/", "", 404, "")
	get("/", "example.test", 404, "")
	check(h.Change("owner", "lab", "one", "hold"))
	get("/", "", 503, "")
	check(h.Change("owner", "lab", "one", "resume"))
	busy := reserve()
	defer busy.Close()
	for _, port := range []int{80, 20000, 29999, 65536, busy.Addr().(*net.TCPAddr).Port} {
		next := r
		next.Port = port
		if h.UpdateRoute("owner", next) != ErrPort {
			t.Fatal("bad port accepted", port)
		}
		get("/", "", 200, "one")
	}
	other := h.Route("lab", "two")
	other.Port = r.Port
	if h.UpdateRoute("owner", other) != ErrPort {
		t.Fatal("duplicate listener")
	}
	h.ClosePorts()
	taken, err := net.Listen("tcp4", target(r.Port))
	check(err)
	h, err = New(db, "example.test")
	check(err)
	h.RestorePorts()
	if h.PortReady(r.Port) || h.Route("lab", "one").Port != r.Port {
		t.Fatal("unavailable assignment lost")
	}
	check(taken.Close())
	check(h.UpdateRoute("owner", r))
	get("/", "", 200, "one")
	h.ClosePorts()
	h, err = New(db, "example.test")
	check(err)
	h.RestorePorts()
	get("/", "", 200, "one")
	check(h.Change("owner", "lab", "one", "stop"))
	get("/", "", 404, "")
	saved := r.Port
	r.Port = 0
	check(h.UpdateRoute("owner", r))
	if h.PortReady(saved) {
		t.Fatal("listener still open")
	}
}
