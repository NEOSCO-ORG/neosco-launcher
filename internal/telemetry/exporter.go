// Package telemetry sends bounded, allowlisted OTLP signals. Collecting an
// event never waits for network access or stores a request or error message.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type Settings struct {
	Paused      bool   `json:"paused,omitempty"`
	Endpoint    string `json:"endpoint"`
	Token       string `json:"token"`
	Auth        string `json:"auth,omitempty"`
	Sample      int    `json:"sample"`
	TrustParent bool   `json:"trustParent"`
	Inject      bool   `json:"injectApps"`
	Rum         bool   `json:"rum"`
	Level       string `json:"level"`
}

func (c Settings) authMode() string {
	if c.Auth == "" {
		return "bearer"
	}
	return c.Auth
}

func (c Settings) Valid() bool {
	u, err := url.Parse(c.Endpoint)
	mode := c.authMode()
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && len(c.Endpoint) <= 2048 && len(c.Token) <= 4096 && !strings.ContainsAny(c.Token, "\n\r\x00") && (mode == "bearer" || mode == "basic") && c.Sample >= 0 && c.Sample <= 100 && (c.Level == "info" || c.Level == "error")
}

func (c Settings) authorization() string {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return ""
	}
	if c.authMode() == "basic" {
		if strings.HasPrefix(strings.ToLower(token), "basic ") {
			token = strings.TrimSpace(token[6:])
		}
		if strings.Contains(token, ":") {
			token = base64.StdEncoding.EncodeToString([]byte(token))
		}
		return "Basic " + token
	}
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		return "Bearer " + strings.TrimSpace(token[7:])
	}
	return "Bearer " + token
}

type Status struct {
	Host          string `json:"host,omitempty"`
	Authenticated bool   `json:"authenticated"`
	Paused        bool   `json:"paused,omitempty"`
	Enabled       bool   `json:"enabled"`
	State         string `json:"state"`
	Message       string `json:"message,omitempty"`
	Auth          string `json:"auth"`
	Dropped       uint64 `json:"dropped"`
	Sample        int    `json:"sample"`
	TrustParent   bool   `json:"trustParent"`
	Inject        bool   `json:"injectApps"`
	Rum           bool   `json:"rum"`
	Level         string `json:"level"`
	LastAttempt   int64  `json:"lastAttempt"`
}
type session struct {
	config Settings
	ctx    context.Context
	cancel context.CancelFunc
}
type Exporter struct {
	edit     sync.Mutex
	mu       sync.Mutex
	current  *session
	queue    []event
	rumQueue []rumEvent
	secQueue []queuedSecurityEvent
	status   Status
}

var ErrSettings = errors.New("check the HTTPS collector URL, sampling percentage and log level")

func (e *Exporter) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	result := e.status
	if result.State == "" {
		result.State = "off"
	}
	return result
}
func (e *Exporter) apply(c *Settings) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current != nil {
		e.current.cancel()
	}
	e.current = nil
	e.queue = nil
	e.rumQueue = nil
	e.secQueue = nil
	e.status = Status{}
	if c != nil {
		ctx, cancel := context.WithCancel(context.Background())
		e.current = &session{*c, ctx, cancel}
		e.status = Status{Enabled: true, State: "pending", Auth: c.authMode(), Sample: c.Sample, TrustParent: c.TrustParent, Inject: c.Inject, Rum: c.Rum, Level: c.Level, Authenticated: c.authorization() != ""}
		if endpoint, err := url.Parse(c.Endpoint); err == nil {
			e.status.Host = endpoint.Host
		}
		if c.Paused {
			cancel()
			e.current = nil
			e.status.Paused = true
			e.status.Enabled = false
			e.status.State = "paused"
		}
	}
}

// ProcessEnv returns optional OpenTelemetry variables for an application
// process and the credential value that must be redacted from its logs.
func (e *Exporter) ProcessEnv(env, app string) ([]string, string) {
	if !stableKey.MatchString(env) || !stableKey.MatchString(app) {
		return nil, ""
	}
	e.mu.Lock()
	current := e.current
	e.mu.Unlock()
	if current == nil || !current.config.Inject {
		return nil, ""
	}
	endpoint := strings.TrimRight(current.config.Endpoint, "/")
	vars := []string{
		"OTEL_SERVICE_NAME=neosco-" + env + "-" + app,
		"OTEL_EXPORTER_OTLP_ENDPOINT=" + endpoint,
		"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
		"OTEL_RESOURCE_ATTRIBUTES=service.namespace=neosco-launcher,deployment.environment=" + env,
	}
	if header := current.config.authorization(); header != "" {
		value := strings.ReplaceAll(url.QueryEscape(header), "+", "%20")
		vars = append(vars, "OTEL_EXPORTER_OTLP_HEADERS=Authorization="+value)
	}
	return vars, current.config.Token
}

func (e *Exporter) Load(db *state.Store) {
	e.edit.Lock()
	defer e.edit.Unlock()
	e.apply(nil)
	raw, err := db.Telemetry()
	var c Settings
	if err != nil || len(raw) != 0 && (json.Unmarshal(raw, &c) != nil || !c.Valid()) {
		e.mu.Lock()
		e.status = Status{State: "invalid"}
		e.mu.Unlock()
		return
	}
	if len(raw) > 0 {
		e.apply(&c)
	}
}
func (e *Exporter) Configure(db *state.Store, actor string, c *Settings) error {
	e.edit.Lock()
	defer e.edit.Unlock()
	var data []byte
	if c != nil {
		if !c.Valid() {
			return ErrSettings
		}
		data, _ = json.Marshal(c)
	}
	if err := db.SetTelemetry(actor, data); err != nil {
		return err
	}
	e.apply(c)
	return nil
}

// Pause retains the encrypted configuration. A paused exporter has no active
// session, so it cannot collect events or inject credentials into new processes.
func (e *Exporter) Pause(db *state.Store, actor string, paused bool) error {
	e.edit.Lock()
	defer e.edit.Unlock()
	raw, err := db.Telemetry()
	if err != nil {
		return err
	}
	var c Settings
	if json.Unmarshal(raw, &c) != nil || !c.Valid() {
		return ErrSettings
	}
	c.Paused = paused
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err = db.SetTelemetry(actor, data); err != nil {
		return err
	}
	e.apply(&c)
	return nil
}

// Test sends one synthetic metric using the saved session. It cannot consume
// queued events or overwrite the most recent scheduled export outcome.
func (e *Exporter) Test(ctx context.Context, transport http.RoundTripper) error {
	e.mu.Lock()
	current := e.current
	e.mu.Unlock()
	if current == nil {
		return errors.New("Enable export before testing the saved collector.")
	}
	probe := Exporter{current: current}
	probe.flush(ctx, transport, func() []Point { return []Point{{Name: "launcher.collector.test", Value: 1}} })
	e.mu.Lock()
	defer e.mu.Unlock()
	if current != e.current {
		return errors.New("Collector settings changed. Test again.")
	}
	if probe.status.State != "accepted" {
		return errors.New(probe.status.Message)
	}
	return nil
}

type event struct {
	name, env, app      string
	trace, span, parent []byte
	start, end          uint64
	failed, sampled     bool
	status              int
}
type Span struct {
	owner      *Exporter
	generation *session
	record     event
}

var parentPattern = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
var stableKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func (e *Exporter) Start(name, env, app string, headers http.Header) *Span {
	e.mu.Lock()
	current := e.current
	e.mu.Unlock()
	if current == nil {
		return nil
	}
	switch name {
	case "http.request", "application.start", "application.restart", "application.stop", "application.reload", "application.hold", "application.resume", "application.health", "deployment", "rollback", "release.discovery", "release.index", "database.query", "database.schema", "database.check", "database.backup", "database.restore", "database.scheduled-backup":
	default:
		return nil
	}
	if !stableKey.MatchString(env) {
		env = ""
	}
	if !stableKey.MatchString(app) {
		app = ""
	}
	v := event{name: name, env: env, app: app, trace: make([]byte, 16), span: make([]byte, 8), start: uint64(time.Now().UnixNano())}
	rand.Read(v.trace)
	rand.Read(v.span)
	v.sampled = name != "http.request" && name != "application.health" || int(v.span[0])*100 < current.config.Sample*256
	if headers != nil {
		if current.config.TrustParent && len(headers.Values("Traceparent")) == 1 {
			parts := parentPattern.FindStringSubmatch(headers.Get("Traceparent"))
			if len(parts) > 0 && strings.Trim(parts[1], "0") != "" && strings.Trim(parts[2], "0") != "" {
				v.trace, _ = hex.DecodeString(parts[1])
				v.parent, _ = hex.DecodeString(parts[2])
			}
		}
		flags := "00"
		if v.sampled {
			flags = "01"
		}
		headers.Set("Traceparent", "00-"+hex.EncodeToString(v.trace)+"-"+hex.EncodeToString(v.span)+"-"+flags)
		headers.Del("Tracestate")
		headers.Del("Baggage")
	}
	return &Span{owner: e, generation: current, record: v}
}
func (s *Span) End(status int, failed bool) {
	if s == nil || !s.record.sampled && !failed {
		return
	}
	v := s.record
	v.end = uint64(time.Now().UnixNano())
	v.status, v.failed = status, failed
	e := s.owner
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current != s.generation {
		return
	}
	if len(e.queue) >= 1024 {
		e.status.Dropped++
		return
	}
	e.queue = append(e.queue, v)
}

type Label struct {
	Key   string
	Value string
}

type Point struct {
	Name, Environment, App string
	Value                  float64
	Counter                bool
	Labels                 []Label
}

func (e *Exporter) Run(ctx context.Context, transport http.RoundTripper, collect func() []Point) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			e.flush(ctx, transport, collect)
		}
	}
}
func (e *Exporter) flush(ctx context.Context, transport http.RoundTripper, collect func() []Point) {
	e.mu.Lock()
	current, batch, rumBatch, secBatch := e.current, e.queue, e.rumQueue, e.secQueue
	e.queue, e.rumQueue, e.secQueue = nil, nil, nil
	e.mu.Unlock()
	if current == nil {
		return
	}
	job, cancel := context.WithTimeout(current.ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	failure := ""
	fail := func(signal string, err error) {
		if failure != "" {
			return
		}
		if err == nil {
			failure = signal + ": export failed"
		} else {
			failure = signal + ": " + err.Error()
		}
	}
	send := func(signal string, data proto.Message) bool {
		raw, err := proto.Marshal(data)
		if err != nil || len(raw) > 4<<20 {
			fail(signal, errors.New("payload too large"))
			return false
		}
		req, err := http.NewRequestWithContext(job, "POST", strings.TrimRight(current.config.Endpoint, "/")+"/v1/"+signal, bytes.NewReader(raw))
		if err != nil {
			fail(signal, errors.New("invalid request"))
			return false
		}
		req.Header.Set("Content-Type", "application/x-protobuf")
		if header := current.config.authorization(); header != "" {
			req.Header.Set("Authorization", header)
		}
		res, err := client.Do(req)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				fail(signal, errors.New("request timed out"))
			} else {
				fail(signal, errors.New("collector unreachable"))
			}
			return false
		}
		defer res.Body.Close()
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			fail(signal, fmt.Errorf("HTTP %d", res.StatusCode))
			return false
		}
		kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
		body, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		if err != nil || len(body) > 65536 {
			fail(signal, errors.New("invalid response"))
			return false
		}
		if (kind == "application/x-protobuf" || kind == "application/protobuf") && len(body) > 0 && !accepted(body) {
			fail(signal, errors.New("collector reported partial failure"))
			return false
		}
		return true
	}
	points := collect()
	sent := false
	ok := true
	if len(points) > 0 {
		sent = true
		if !send("metrics", metricsData(points)) {
			ok = false
		}
	}
	if len(batch) > 0 || len(rumBatch) > 0 {
		sent = true
		if !send("traces", traceData(batch, rumBatch)) {
			ok = false
		}
	}
	var secEvents []SecurityEvent
	if len(secBatch) > 0 {
		secEvents = make([]SecurityEvent, len(secBatch))
		for i, item := range secBatch {
			secEvents[i] = item.event
		}
	}
	logsFailed := false
	if logs := logData(batch, rumBatch, secEvents, current.config.Level); logs != nil {
		sent = true
		if !send("logs", logs) {
			ok = false
			logsFailed = true
		}
	}
	if !sent {
		fail("export", errors.New("no signals collected"))
		ok = false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if current != e.current {
		return
	}
	if logsFailed && len(secBatch) > 0 {
		var retryable []queuedSecurityEvent
		var dropped uint64
		for _, item := range secBatch {
			if item.retries < securityMaxRetries {
				item.retries++
				retryable = append(retryable, item)
			} else {
				dropped++
			}
		}
		if len(retryable) > 0 {
			total := len(retryable) + len(e.secQueue)
			if total > securityQueueLimit {
				overflow := total - securityQueueLimit
				if overflow >= len(retryable) {
					dropped += uint64(len(retryable))
					retryable = nil
				} else {
					dropped += uint64(overflow)
					retryable = retryable[overflow:]
				}
			}
			if len(retryable) > 0 {
				e.secQueue = append(retryable, e.secQueue...)
			}
		}
		e.status.Dropped += dropped
	}
	e.status.State = "accepted"
	e.status.Message = ""
	if !ok {
		e.status.State = "failed"
		e.status.Message = failure
	}
	e.status.LastAttempt = time.Now().Unix()
}

// All OTLP export responses use field 1 for the optional partial success
// message. Surface even a warning there for the operator to investigate.
func accepted(data []byte) bool {
	for len(data) > 0 {
		n, typ, size := protowire.ConsumeTag(data)
		if size < 0 {
			return false
		}
		data = data[size:]
		if n == 1 {
			if typ != protowire.BytesType {
				return false
			}
			b, k := protowire.ConsumeBytes(data)
			if k < 0 || len(b) != 0 {
				return false
			}
			data = data[k:]
		} else {
			k := protowire.ConsumeFieldValue(n, typ, data)
			if k < 0 {
				return false
			}
			data = data[k:]
		}
	}
	return true
}
