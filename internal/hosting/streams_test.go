package hosting

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

// The fixture runs in both process slots. Each reply identifies the slot
// that actually accepted the request, including established connections.
func TestStreamingFixture(t *testing.T) {
	port := os.Getenv("PORT")
	if port == "" || os.Args[len(os.Args)-1] != "streams" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/socket", websocket.Handler(func(c *websocket.Conn) {
		for {
			var msg string
			if websocket.Message.Receive(c, &msg) != nil || websocket.Message.Send(c, port+":"+msg) != nil {
				return
			}
		}
	}))
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "id: 42\ndata: %s:%s\n\n", port, r.Header.Get("Last-Event-ID"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, port) })
	t.Fatal(http.ListenAndServe("127.0.0.1:"+port, mux))
}

func TestStreamReconnectDuringProcessSwitch(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	must(err)
	defer db.Close()
	_, err = db.CreateEnvironment("tester", "lab", "Lab")
	must(err)
	server := httptest.NewUnstartedServer(nil)
	h, err := New(db, server.Listener.Addr().String())
	must(err)
	server.Config.Handler = h
	server.Start()
	defer server.Close()
	exe, err := os.Executable()
	must(err)
	cfg := state.Config{Kind: "process", Path: exe, Health: "/ready", Args: []string{"-test.run=^TestStreamingFixture$", "--", "streams"}, Parallel: true}
	must(h.Configure("tester", "lab", "service", cfg, true))
	must(h.SetSupervision("tester", "lab", "service", state.Supervision{StartSeconds: 30, DrainSeconds: 20, StopSeconds: 5, Failures: 3, Backoff: 10, Limit: 3}))
	must(h.Change("tester", "lab", "service", "start"))
	defer func() {
		if err := h.Change("tester", "lab", "service", "stop"); err != nil {
			t.Error("stop", err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	base := server.URL + "/lab/service/"
	get := func(path, last string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		must(err)
		if last != "" {
			req.Header.Set("Last-Event-ID", last)
		}
		res, err := server.Client().Do(req)
		must(err)
		if res.StatusCode != 200 {
			res.Body.Close()
			t.Fatalf("unexpected HTTP %d during cutover", res.StatusCode)
		}
		return res
	}
	serving := func() string {
		res := get("ready", "")
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		must(err)
		return string(b)
	}
	connect := func() *websocket.Conn {
		config, err := websocket.NewConfig("ws"+strings.TrimPrefix(base, "http")+"socket", server.URL)
		must(err)
		conn, err := config.DialContext(ctx)
		must(err)
		deadline, _ := ctx.Deadline()
		must(conn.SetDeadline(deadline))
		return conn
	}
	echo := func(c *websocket.Conn, slot string) {
		t.Helper()
		must(websocket.Message.Send(c, "ping"))
		var reply string
		must(websocket.Message.Receive(c, &reply))
		if reply != slot+":ping" {
			t.Fatal("wrong socket upstream", reply)
		}
	}
	events := func(slot, last string) io.ReadCloser {
		t.Helper()
		body := get("events", last).Body
		reader := bufio.NewReader(body)
		for _, want := range []string{"id: 42\n", "data: " + slot + ":" + last + "\n", "\n"} {
			line, err := reader.ReadString('\n')
			if err != nil || line != want {
				body.Close()
				t.Fatal("unexpected stream event", line, err)
			}
		}
		return body
	}
	var switched chan error
	// Drain the original connections and await the reload before stopping.
	defer func() {
		if switched != nil {
			if err := <-switched; err != nil {
				t.Error("reload", err)
			}
		}
	}()
	old := serving()
	first := connect()
	defer first.Close()
	echo(first, old)
	stream := events(old, "")
	defer stream.Close()
	before := h.metrics.snapshot("/lab/service/")
	if before.InFlight != 2 || before.UpstreamFirstBytes != 3 || before.UpstreamFirstByteSeconds <= 0 {
		t.Fatalf("first-byte samples must include open streams: %+v", before)
	}
	switched = make(chan error, 1)
	go func() { switched <- h.Change("tester", "lab", "service", "reload") }()
	current := old
	for current == old {
		select {
		case err := <-switched:
			switched = nil
			t.Fatalf("reload ended before outstanding requests drained: %v", err)
		case <-time.After(25 * time.Millisecond):
			current = serving()
		}
	}
	after := h.metrics.snapshot("/lab/service/")
	if after.UpstreamNew <= before.UpstreamNew || after.UpstreamFirstBytes <= before.UpstreamFirstBytes {
		t.Fatalf("new process slot missing from proxy samples: %+v", after)
	}
	echo(first, old)
	next := connect()
	defer next.Close()
	echo(next, current)
	resumed := events(current, "42")
	resumed.Close()
}
