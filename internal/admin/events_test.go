package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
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

func parseSSEPayloads(t *testing.T, body string) []sseChangePayload {
	t.Helper()
	var payloads []sseChangePayload
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var payload sseChangePayload
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &payload); err != nil {
			t.Fatalf("invalid SSE JSON %q: %v", line, err)
		}
		payloads = append(payloads, payload)
	}
	return payloads
}

func TestEventHubReplayAndReset(t *testing.T) {
	var hub eventHub
	sub, replay, reset, latest := hub.subscribe(0, false)
	if len(replay) != 0 || reset || latest != 0 {
		t.Fatal("unexpected initial subscription", replay, reset, latest)
	}
	first := hub.publish([]string{"overview", "audit"}, "")
	if first.ID != 1 || !slices.Equal(first.Scopes, []string{"overview", "audit"}) {
		t.Fatal("event mismatch", first)
	}
	select {
	case got := <-sub.ch:
		if got.ID != first.ID || !slices.Equal(got.Scopes, first.Scopes) || got.Env != first.Env {
			t.Fatal("event not delivered", got)
		}
	default:
		t.Fatal("event was not broadcast")
	}
	hub.unsubscribe(sub)
	_, replay, reset, latest = hub.subscribe(0, true)
	if reset || latest != 1 || len(replay) != 1 || replay[0].ID != 1 || !slices.Equal(replay[0].Scopes, []string{"overview", "audit"}) {
		t.Fatal("cursor zero replay mismatch", replay, reset, latest)
	}
	hub.publish([]string{"apps", "overview"}, "lab")
	_, replay, reset, latest = hub.subscribe(1, true)
	if reset || latest != 2 || len(replay) != 1 || replay[0].ID != 2 || replay[0].Env != "lab" {
		t.Fatal("replay mismatch", replay, reset, latest)
	}
	_, replay, reset, latest = hub.subscribe(99, true)
	if !reset || latest != 2 {
		t.Fatal("future cursor not reset", replay, reset, latest)
	}
	for i := 0; i < eventHistoryLimit+2; i++ {
		hub.publish([]string{"overview"}, "")
	}
	_, replay, reset, latest = hub.subscribe(0, true)
	if !reset || latest != uint64(eventHistoryLimit+4) {
		t.Fatal("evicted cursor zero not reset", replay, reset, latest)
	}
	_, replay, reset, latest = hub.subscribe(2, true)
	if !reset || latest != uint64(eventHistoryLimit+4) {
		t.Fatal("old cursor not reset", replay, reset, latest)
	}
}

func TestEventHubSlowSubscriberOverflowResetsWithoutBlocking(t *testing.T) {
	var hub eventHub
	sub, _, _, _ := hub.subscribe(0, false)
	defer hub.unsubscribe(sub)

	// Fill the subscriber buffer and overflow it without reading.
	total := cap(sub.ch) + 5
	for i := 0; i < total; i++ {
		hub.publish([]string{"apps"}, "lab")
	}
	// Reading the next event from the channel and resolving must collapse into a reset frame.
	raw := <-sub.ch
	resolved := hub.resolve(sub, raw)
	if !resolved.Reset || resolved.ID != uint64(total) {
		t.Fatalf("expected reset with latest id %d, got %+v", total, resolved)
	}
	// Subsequent events deliver normally with their scopes.
	next := hub.publish([]string{"runtimes"}, "")
	got := hub.resolve(sub, <-sub.ch)
	if got.Reset || got.ID != next.ID || !slices.Equal(got.Scopes, []string{"runtimes"}) {
		t.Fatalf("expected normal scoped event after reset, got %+v", got)
	}
}

func TestAllMutatingRoutesHaveEventScopes(t *testing.T) {
	s, _ := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	for _, pattern := range s.operations {
		if !strings.HasPrefix(pattern, "POST ") || deferredMutation(pattern) {
			continue
		}
		if scopes := eventScopes(pattern); len(scopes) == 0 {
			t.Errorf("mutating route %q has no event scopes", pattern)
		}
	}
}

func TestLauncherEventStreamSyncsMutation(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	hostSvc, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(hostSvc)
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

	// Environment creation emits scoped overview change without env.
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	waitFor(`"scopes":["overview","audit"]`)
	if !strings.Contains(stream.text(), "id: ") {
		t.Fatal("event id missing", stream.text())
	}

	// Environment-scoped mutation includes env key.
	request(t, s, "environments/lab/rename", `{"name":"Lab Renamed"}`, owner, csrf, 204)
	waitFor(`"env":"lab"`)

	// Read-only inspection actions must not publish mutation events.
	before := s.events.next
	trafficInspect := request(t, s, "traffic", `{"action":"inspect","environment":"lab"}`, owner, csrf, 200)
	if s.events.next != before {
		t.Fatal("read-only traffic inspect published an event")
	}
	var trafficView struct{ Revision string }
	if err := json.Unmarshal(trafficInspect.Body.Bytes(), &trafficView); err != nil {
		t.Fatal(err)
	}
	request(t, s, "traffic", `{"action":"save","environment":"lab","revision":"`+trafficView.Revision+`","settings":{}}`, owner, csrf, 200)
	waitFor(`"scopes":["traffic","audit"],"env":"lab"`)

	before = s.events.next
	pageInspect := request(t, s, "error-pages", `{"action":"inspect","environment":"lab","status":404}`, owner, csrf, 200)
	if s.events.next != before {
		t.Fatal("read-only error page inspect published an event")
	}
	var pageView struct{ Revision string }
	if err := json.Unmarshal(pageInspect.Body.Bytes(), &pageView); err != nil {
		t.Fatal(err)
	}
	request(t, s, "error-pages", `{"action":"save","environment":"lab","status":404,"revision":"`+pageView.Revision+`","settings":{"template":"Not found"}}`, owner, csrf, 200)
	waitFor(`"scopes":["error-pages","audit"],"env":"lab"`)

	before = s.events.next
	request(t, s, "traffic/acknowledgments", `{"action":"acknowledge","environment":"lab","app":"app","rule":"script-element","path":"/search"}`, owner, csrf, 200)
	if s.events.next != before+1 {
		t.Fatalf("expected 1 event for traffic acknowledgment, got %d", s.events.next-before)
	}
	waitFor(`"scopes":["traffic","audit"],"env":"lab"`)

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("event stream did not stop")
	}
}

func TestLauncherEventStreamReplayHeader(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	request(t, s, "environments/lab/rename", `{"name":"Lab Two"}`, owner, csrf, 204)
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
	for !strings.Contains(stream.text(), "id: 3") {
		select {
		case <-stream.writable:
		case <-deadline:
			t.Fatal("replayed event missing", stream.text())
		}
	}
	if strings.Contains(stream.text(), "id: 1") {
		t.Fatal("replayed an event at or before the cursor")
	}
	payloads := parseSSEPayloads(t, stream.text())
	if len(payloads) != 2 ||
		payloads[0].Type != "change" || payloads[0].Env != "" || !slices.Equal(payloads[0].Scopes, []string{"overview", "audit"}) ||
		payloads[1].Type != "change" || payloads[1].Env != "lab" || !slices.Equal(payloads[1].Scopes, []string{"overview", "audit"}) {
		t.Fatalf("unexpected replayed payloads: %+v", payloads)
	}
	cancel()
	<-done
}

func TestLauncherEventStreamCursorReset(t *testing.T) {
	s, code := newServer(t)
	s.eventWindow = 50 * time.Millisecond
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)

	stream := newStreamRecorder()
	r := httptest.NewRequest("GET", "http://"+host+api+"events", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Cookie", owner)
	r.Header.Set("Last-Event-ID", "999")
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(stream, r)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("reset event stream did not roll over")
	}
	payloads := parseSSEPayloads(t, stream.text())
	if len(payloads) < 1 || payloads[0].Type != "change" || !payloads[0].Reset || len(payloads[0].Scopes) != 0 {
		t.Fatalf("expected reset change payload on invalid cursor, got %+v (%s)", payloads, stream.text())
	}
}

func TestLauncherEventStreamInitialCursorZeroReplayAndRollover(t *testing.T) {
	s, code := newServer(t)
	s.eventWindow = 50 * time.Millisecond
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	// Start from cursor 0 as on a fresh server boot with an authenticated session.
	s.events = eventHub{}

	// Initial connect before any mutations emits id: 0 sync frame before : connected
	// and emits a rollover frame when eventStreamWindow expires.
	stream := newStreamRecorder()
	r := httptest.NewRequest("GET", "http://"+host+api+"events", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Cookie", owner)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeHTTP(stream, r)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("event stream did not roll over")
	}
	body := stream.text()
	syncFrame := "id: 0\ndata: {\"type\":\"sync\"}\n\n"
	syncIdx := strings.Index(body, syncFrame)
	connIdx := strings.Index(body, ": connected\n\n")
	rollIdx := strings.Index(body, "data: {\"type\":\"rollover\"}\n\n")
	if syncIdx < 0 || connIdx < 0 || syncIdx > connIdx {
		t.Fatal("initial sync cursor frame missing or after connected", body)
	}
	if rollIdx < 0 || rollIdx < connIdx {
		t.Fatal("rollover frame missing on stream window expiry", body)
	}

	// A mutation during the rollover gap is replayed when the client reconnects with Last-Event-ID: 0.
	request(t, s, "environments", `{"name":"Gap","key":"gap"}`, owner, csrf, 201)
	replayStream := newStreamRecorder()
	replayReq := httptest.NewRequest("GET", "http://"+host+api+"events", nil)
	replayReq.RemoteAddr = "127.0.0.1:12345"
	replayReq.Header.Set("Cookie", owner)
	replayReq.Header.Set("Last-Event-ID", "0")
	replayDone := make(chan struct{})
	go func() {
		defer close(replayDone)
		s.ServeHTTP(replayStream, replayReq)
	}()
	select {
	case <-replayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("replayed event stream did not roll over")
	}
	replayBody := replayStream.text()
	if !strings.Contains(replayBody, "id: 1\ndata: {\"type\":\"change\",\"scopes\":[\"overview\",\"audit\"]}\n\n") {
		t.Fatal("Last-Event-ID: 0 did not replay scoped event 1", replayBody)
	}
	if !strings.Contains(replayBody, "data: {\"type\":\"rollover\"}\n\n") {
		t.Fatal("rollover frame missing after replay", replayBody)
	}

	// Reconnecting with Last-Event-ID: 1 when no new events occurred emits sync id: 1 (no change).
	idleStream := newStreamRecorder()
	idleReq := httptest.NewRequest("GET", "http://"+host+api+"events", nil)
	idleReq.RemoteAddr = "127.0.0.1:12345"
	idleReq.Header.Set("Cookie", owner)
	idleReq.Header.Set("Last-Event-ID", "1")
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		s.ServeHTTP(idleStream, idleReq)
	}()
	select {
	case <-idleDone:
	case <-time.After(3 * time.Second):
		t.Fatal("idle event stream did not roll over")
	}
	idleBody := idleStream.text()
	if !strings.Contains(idleBody, "id: 1\ndata: {\"type\":\"sync\"}\n\n") {
		t.Fatal("idle reconnect did not emit sync cursor frame", idleBody)
	}
	if strings.Contains(idleBody, `"type":"change"`) {
		t.Fatal("idle reconnect unexpectedly emitted change event", idleBody)
	}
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
