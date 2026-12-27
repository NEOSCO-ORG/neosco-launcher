package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	eventHistoryLimit = 64
	eventStreamWindow = 12 * time.Second
)

type launcherEvent struct {
	ID     uint64
	Scopes []string
	Env    string
	Reset  bool
}

type sseChangePayload struct {
	Type   string   `json:"type"`
	Scopes []string `json:"scopes,omitempty"`
	Env    string   `json:"env,omitempty"`
	Reset  bool     `json:"reset,omitempty"`
}

type eventSubscriber struct {
	ch         chan launcherEvent
	needsReset bool
	resetID    uint64
}

type eventHub struct {
	mu          sync.Mutex
	next        uint64
	history     []launcherEvent
	subscribers map[*eventSubscriber]struct{}
}

func (h *eventHub) publish(scopes []string, env string) launcherEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next++
	event := launcherEvent{
		ID:     h.next,
		Scopes: slices.Clone(scopes),
		Env:    env,
	}
	h.history = append(h.history, event)
	if len(h.history) > eventHistoryLimit {
		h.history = append([]launcherEvent(nil), h.history[len(h.history)-eventHistoryLimit:]...)
	}
	for sub := range h.subscribers {
		if sub.needsReset {
			sub.resetID = event.ID
			select {
			case sub.ch <- launcherEvent{ID: event.ID, Reset: true}:
				sub.needsReset = false
				sub.resetID = 0
			default:
			}
			continue
		}
		select {
		case sub.ch <- event:
		default:
			// Never block an HTTP mutation on a slow stream. Mark the
			// subscriber so its next delivery forces a full refresh.
			sub.needsReset = true
			sub.resetID = event.ID
		}
	}
	return event
}

func (h *eventHub) resolve(sub *eventSubscriber, event launcherEvent) launcherEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !sub.needsReset {
		return event
	}
	latestID := max(event.ID, sub.resetID)
	for {
		select {
		case queued := <-sub.ch:
			if queued.ID > latestID {
				latestID = queued.ID
			}
		default:
			sub.needsReset = false
			sub.resetID = 0
			return launcherEvent{ID: latestID, Reset: true}
		}
	}
}

func (h *eventHub) subscribe(lastID uint64, hasCursor bool) (*eventSubscriber, []launcherEvent, bool, uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subscribers == nil {
		h.subscribers = map[*eventSubscriber]struct{}{}
	}
	sub := &eventSubscriber{ch: make(chan launcherEvent, 32)}
	h.subscribers[sub] = struct{}{}
	latest := h.next
	if !hasCursor {
		return sub, nil, false, latest
	}
	if lastID > latest {
		return sub, nil, true, latest
	}
	if len(h.history) > 0 && lastID < h.history[0].ID-1 {
		return sub, nil, true, latest
	}
	replay := make([]launcherEvent, 0, len(h.history))
	for _, event := range h.history {
		if event.ID > lastID {
			replay = append(replay, event)
		}
	}
	return sub, replay, false, latest
}

func (h *eventHub) unsubscribe(sub *eventSubscriber) {
	h.mu.Lock()
	delete(h.subscribers, sub)
	h.mu.Unlock()
}

func (s *Server) publishChange(scopes []string, env string) {
	s.events.publish(scopes, env)
}

func (s *Server) streamWindow() time.Duration {
	if s.eventWindow > 0 {
		return s.eventWindow
	}
	return eventStreamWindow
}

func (s *Server) launcherEvents(w http.ResponseWriter, r *http.Request, v session) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	var lastID uint64
	var hasCursor bool
	if raw := r.Header.Get("Last-Event-ID"); raw != "" {
		if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
			lastID = parsed
			hasCursor = true
		}
	}
	sub, replay, reset, latest := s.events.subscribe(lastID, hasCursor)
	defer s.events.unsubscribe(sub)
	controller := http.NewResponseController(w)
	writeEvent := func(event launcherEvent) error {
		payload := sseChangePayload{
			Type:  "change",
			Reset: event.Reset,
		}
		if !event.Reset {
			payload.Scopes = event.Scopes
			payload.Env = event.Env
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", event.ID, data); err != nil {
			return err
		}
		return controller.Flush()
	}
	if reset {
		if err := writeEvent(launcherEvent{ID: latest, Reset: true}); err != nil {
			return
		}
	} else if len(replay) > 0 {
		for _, event := range replay {
			if err := writeEvent(event); err != nil {
				return
			}
		}
	} else {
		if _, err := fmt.Fprintf(w, "id: %d\ndata: {\"type\":\"sync\"}\n\n", latest); err != nil {
			return
		}
		if err := controller.Flush(); err != nil {
			return
		}
	}
	if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
		return
	}
	if err := controller.Flush(); err != nil {
		return
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	end := time.NewTimer(s.streamWindow())
	defer end.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdown:
			return
		case <-end.C:
			if _, err := fmt.Fprint(w, "data: {\"type\":\"rollover\"}\n\n"); err == nil {
				_ = controller.Flush()
			}
			return
		case event := <-sub.ch:
			event = s.events.resolve(sub, event)
			if err := writeEvent(event); err != nil {
				return
			}
		case <-tick.C:
			v = s.current(r)
			if v.user == "" {
				return
			}
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			if err := controller.Flush(); err != nil {
				return
			}
		}
	}
}

type successRecorder struct {
	http.ResponseWriter
	status int
}

func (w *successRecorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *successRecorder) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}

func (w *successRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *successRecorder) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (s *Server) publishOnSuccess(scopes []string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		recorder := &successRecorder{ResponseWriter: w}
		handler(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		if status >= 200 && status < 300 {
			s.publishChange(scopes, r.PathValue("key"))
		}
	}
}
