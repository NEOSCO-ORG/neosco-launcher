package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

type streamRecorder struct {
	mu       sync.Mutex
	header   http.Header
	body     bytes.Buffer
	status   int
	writable chan struct{}
}

func newStreamRecorder() *streamRecorder {
	return &streamRecorder{header: make(http.Header), writable: make(chan struct{}, 64)}
}

func (w *streamRecorder) Header() http.Header { return w.header }
func (w *streamRecorder) WriteHeader(status int) {
	w.mu.Lock()
	if w.status == 0 {
		w.status = status
	}
	w.mu.Unlock()
}
func (w *streamRecorder) Write(data []byte) (int, error) {
	w.mu.Lock()
	w.body.Write(data)
	w.mu.Unlock()
	select {
	case w.writable <- struct{}{}:
	default:
	}
	return len(data), nil
}
func (w *streamRecorder) Flush() {
	select {
	case w.writable <- struct{}{}:
	default:
	}
}
func (w *streamRecorder) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.String()
}

func TestEventHubReplayAndReset(t *testing.T) {
	var hub eventHub
	ch, replay, reset, latest := hub.subscribe(0)
	if len(replay) != 0 || reset || latest != 0 {
		t.Fatal("unexpected initial subscription", replay, reset, latest)
	}
	first := hub.publish()
	if first.ID != 1 {
		t.Fatal("event id", first)
	}
	select {
	case got := <-ch:
		if got != first {
			t.Fatal("event not delivered", got)
		}
	default:
		t.Fatal("event was not broadcast")
	}
	hub.unsubscribe(ch)
	hub.publish()
	_, replay, reset, latest = hub.subscribe(1)
	if reset || latest != 2 || len(replay) != 1 || replay[0].ID != 2 {
		t.Fatal("replay mismatch", replay, reset, latest)
	}
	_, replay, reset, latest = hub.subscribe(99)
	if !reset || latest != 2 {
		t.Fatal("future cursor not reset", replay, reset, latest)
	}
	for i := 0; i < eventHistoryLimit+2; i++ {
		hub.publish()
	}
	_, replay, reset, latest = hub.subscribe(2)
	if !reset || latest != uint64(eventHistoryLimit+4) {
		t.Fatal("old cursor not reset", replay, reset, latest)
	}
}

func TestLauncherEventStreamSyncsMutation(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "events", "", "", "", 401)
	stream := newStreamRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("GET", "http://"+host+api+"events", nil).WithContext(ctx)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Cookie", owner)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(stream, r)
	}()
	waitFor := func(fragment string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			if strings.Contains(stream.text(), fragment) {
				return
			}
			select {
			case <-stream.writable:
			case <-deadline:
				t.Fatal("missing stream fragment", fragment, stream.text())
			}
		}
	}
	waitFor(": connected")
	if stream.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatal("missing event stream content type", stream.Header())
	}
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	waitFor(`data: {"type":"change"}`)
	if !strings.Contains(stream.text(), "id: ") {
		t.Fatal("event id missing", stream.text())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("event stream did not stop")
	}

	// Read-only inspection actions must not publish mutation events.
	host, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(host)
	before := s.events.next
	request(t, s, "traffic", `{"action":"inspect"}`, owner, csrf, 200)
	if s.events.next != before {
		t.Fatal("read-only traffic inspect published an event")
	}
	request(t, s, "error-pages", `{"action":"inspect","status":404}`, owner, csrf, 200)
	if s.events.next != before {
		t.Fatal("read-only error page inspect published an event")
	}
}

func TestLauncherEventStreamReplayHeader(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	request(t, s, "environments", `{"name":"Other","key":"other"}`, owner, csrf, 201)
	stream := newStreamRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest("GET", "http://"+host+api+"events", nil).WithContext(ctx)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Cookie", owner)
	r.Header.Set("Last-Event-ID", "1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(stream, r)
	}()
	deadline := time.After(3 * time.Second)
	for !strings.Contains(stream.text(), "id: 2") {
		select {
		case <-stream.writable:
		case <-deadline:
			t.Fatal("replayed event missing", stream.text())
		}
	}
	if strings.Contains(stream.text(), "id: 1") {
		t.Fatal("replayed an event at or before the cursor")
	}
	// The replay stream must encode the event as valid SSE JSON.
	lines := strings.Split(stream.text(), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "data: ") {
			var payload map[string]string
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &payload); err != nil || payload["type"] != "change" {
				t.Fatal("invalid event payload", line, err)
			}
		}
	}
	cancel()
	<-done
}

func TestUnknownAPIPathAndSPAFallback(t *testing.T) {
	s, _ := newServer(t)
	serve := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "http://"+host+path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{Base, Base + "environments", Base + "environments/lab", Base + "environments/lab/databases", Base + "secops/rules?scope=lab/app"} {
		w := serve(path)
		if w.Code != 200 || w.Body.String() != "test" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Fatal("SPA fallback failed", path, w.Code, w.Header(), w.Body.String())
		}
	}
	for _, path := range []string{Base + "api/v1/unknown", Base + "api", Base + "assets/missing.js", Base + "favicon.png"} {
		w := serve(path)
		if w.Code != 404 || strings.Contains(w.Body.String(), "test") {
			t.Fatal("reserved path served index", path, w.Code, w.Body.String())
		}
	}
}
