package telemetry

import (
	"crypto/rand"
	"errors"
	"math"
	"regexp"
	"time"
)

// BrowserEvent is a bounded launcher-console RUM record. It never carries
// request bodies, headers, credentials, form values or free-form error text.
type BrowserEvent struct {
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	Detail     string  `json:"detail,omitempty"`
	Value      float64 `json:"value,omitempty"`
	DurationMS float64 `json:"durationMs,omitempty"`
	Status     int     `json:"status,omitempty"`
}

type BrowserBatch struct {
	Session string         `json:"session"`
	Events  []BrowserEvent `json:"events"`
}

type rumEvent struct {
	session, kind, name, detail string
	value, duration             float64
	status                      int
	trace, span                 []byte
	start, end                  uint64
}

var (
	ErrBrowser             = errors.New("check browser telemetry event fields")
	browserSessionPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	browserNamePattern     = regexp.MustCompile(`^[A-Za-z0-9/_.-]{1,200}$`)
	browserDetailPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{0,40}$`)
	browserKinds           = map[string]bool{"pageview": true, "web_vital": true, "error": true, "request": true, "interaction": true}
	browserMaxEvents       = 32
	browserQueueLimit      = 512
	browserMaxDurationMS   = float64(time.Hour / time.Millisecond)
	browserMaxNumericValue = 1e9
)

func validNumeric(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= -browserMaxNumericValue && value <= browserMaxNumericValue
}

// AddBrowser queues a validated batch for the next enabled OTLP flush.
func (e *Exporter) AddBrowser(batch BrowserBatch) error {
	if len(batch.Events) == 0 {
		return nil
	}
	if len(batch.Events) > browserMaxEvents || !browserSessionPattern.MatchString(batch.Session) {
		return ErrBrowser
	}
	for _, event := range batch.Events {
		if !browserKinds[event.Kind] || !browserNamePattern.MatchString(event.Name) ||
			!validNumeric(event.Value) || !validNumeric(event.DurationMS) ||
			event.DurationMS < 0 || event.DurationMS > browserMaxDurationMS ||
			event.Status < 0 || event.Status > 599 ||
			!browserDetailPattern.MatchString(event.Detail) {
			return ErrBrowser
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current == nil || !e.current.config.Rum {
		return nil
	}
	now := uint64(time.Now().UnixNano())
	for _, event := range batch.Events {
		if len(e.rumQueue) >= browserQueueLimit {
			e.status.Dropped++
			continue
		}
		traceID := make([]byte, 16)
		spanID := make([]byte, 8)
		_, _ = rand.Read(traceID)
		_, _ = rand.Read(spanID)
		start := now - uint64(event.DurationMS*float64(time.Millisecond))
		if start > now {
			start = now
		}
		e.rumQueue = append(e.rumQueue, rumEvent{
			session: batch.Session, kind: event.Kind, name: event.Name, detail: event.Detail,
			value: event.Value, duration: event.DurationMS, status: event.Status,
			trace: traceID, span: spanID, start: start, end: now,
		})
	}
	return nil
}
