package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	eventHistoryLimit = 64
	eventStreamWindow = 12 * time.Second
)

type launcherEvent struct {
	ID uint64
}

type eventHub struct {
	mu          sync.Mutex
	next        uint64
	history     []launcherEvent
	subscribers map[chan launcherEvent]struct{}
}

func (h *eventHub) publish() launcherEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next++
	event := launcherEvent{ID: h.next}
	h.history = append(h.history, event)
	if len(h.history) > eventHistoryLimit {
		h.history = append([]launcherEvent(nil), h.history[len(h.history)-eventHistoryLimit:]...)
	}
	for ch := range h.subscribers {
		select {
		case ch <- event:
		default:
			// A queued event is already enough to invalidate the refreshable
			// queries; never block an HTTP mutation on a slow stream.
		}
	}
	return event
}

func (h *eventHub) subscribe(lastID uint64, hasCursor bool) (chan launcherEvent, []launcherEvent, bool, uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subscribers == nil {
		h.subscribers = map[chan launcherEvent]struct{}{}
	}
	ch := make(chan launcherEvent, 32)
	h.subscribers[ch] = struct{}{}
	latest := h.next
	if !hasCursor {
		return ch, nil, false, latest
	}
	if lastID > latest {
		return ch, nil, true, latest
	}
	if len(h.history) > 0 && lastID < h.history[0].ID-1 {
		return ch, nil, true, latest
	}
	replay := make([]launcherEvent, 0, len(h.history))
	for _, event := range h.history {
		if event.ID > lastID {
			replay = append(replay, event)
		}
	}
	return ch, replay, false, latest
}

func (h *eventHub) unsubscribe(ch chan launcherEvent) {
	h.mu.Lock()
	delete(h.subscribers, ch)
	h.mu.Unlock()
}

func (s *Server) publishChange() {
	s.events.publish()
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
	ch, replay, reset, latest := s.events.subscribe(lastID, hasCursor)
	defer s.events.unsubscribe(ch)
	controller := http.NewResponseController(w)
	writeEvent := func(id uint64) error {
		if _, err := fmt.Fprintf(w, "id: %d\ndata: {\"type\":\"change\"}\n\n", id); err != nil {
			return err
		}
		return controller.Flush()
	}
	if reset {
		if err := writeEvent(latest); err != nil {
			return
		}
	} else if len(replay) > 0 {
		for _, event := range replay {
			if err := writeEvent(event.ID); err != nil {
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
		case event := <-ch:
			if err := writeEvent(event.ID); err != nil {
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

func (s *Server) publishOnSuccess(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		recorder := &successRecorder{ResponseWriter: w}
		handler(recorder, r)
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		if status >= 200 && status < 300 {
			s.publishChange()
		}
	}
}
