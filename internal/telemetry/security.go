package telemetry

import (
	"path"
	"strings"
	"time"
)

const (
	securityQueueLimit = 1024
	securityMaxRetries = 3
)

type queuedSecurityEvent struct {
	event   SecurityEvent
	retries int
}

// SecurityMatch records a matched WAF rule and the input surface it matched.
type SecurityMatch struct {
	ID     string
	Score  int
	Target string
}

// SecurityEvent is a redacted SecOps admission decision queued for OTLP log
// export. It carries the daily-rotated client hash and cleaned route path,
// never raw client IPs, query values, cookies, authorization headers or bodies.
type SecurityEvent struct {
	At          time.Time
	Environment string
	App         string
	Action      string
	Stage       string
	Reason      string
	ClientHash  string
	Method      string
	Path        string
	Host        string
	Status      int
	Country     string
	Score       int
	Threshold   int
	Matches     []SecurityMatch
}

func sanitizeSecurityPath(raw string) string {
	if raw == "" {
		return ""
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	cleaned := path.Clean(raw)
	if len(cleaned) > 256 {
		cleaned = cleaned[:256]
	}
	return cleaned
}

// RecordSecurity enqueues a redacted blocked, detected, or challenged traffic
// decision for OTLP log export without blocking admission. Excess records
// increment Dropped.
func (e *Exporter) RecordSecurity(ev SecurityEvent) {
	if ev.Action != "blocked" && ev.Action != "detected" && ev.Action != "challenged" {
		return
	}
	ev.Path = sanitizeSecurityPath(ev.Path)
	if !stableKey.MatchString(ev.Environment) {
		ev.Environment = ""
	}
	if !stableKey.MatchString(ev.App) {
		ev.App = ""
	}
	if ev.At.IsZero() {
		ev.At = time.Now()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current == nil {
		return
	}
	if len(e.secQueue) >= securityQueueLimit {
		e.status.Dropped++
		return
	}
	e.secQueue = append(e.secQueue, queuedSecurityEvent{event: ev})
}
