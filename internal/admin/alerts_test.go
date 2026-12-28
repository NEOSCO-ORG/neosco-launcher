package admin

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"modernc.org/sqlite"
)

func TestIncidentWorkflow(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"operator","password":%q,"create":true,"roles":{"lab":"operator"}}`, pass), owner, csrf, 204)
	user, token := signIn(t, s, "operator", pass, "")
	request(t, s, "alerts", "", user, token, 403)
	request(t, s, "alerts", "{}", user, token, 403)
	secret := "123:" + rand.Text()
	call := func(data string, want int) string {
		return request(t, s, "alerts", data, owner, csrf, want).Body.String()
	}
	call(`{"action":"save","name":"notify","kind":"discord","url":"http://example.test/"}`, 400)
	call(fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1212","environment":"lab","critical":true}`, secret), 204)
	call(fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1212","environment":"lab","critical":true}`, secret), 409)
	if body := call("", 200) + request(t, s, "audit", "", owner, csrf, 200).Body.String(); strings.Contains(body, secret) || strings.Contains(body, "-1212") {
		t.Fatal("credentials leaked")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(s.db.RotateKey("owner"))
	now := time.Now()
	take := func(want string, ok bool) {
		t.Helper()
		d, err := s.db.NextDelivery(now)
		if want == "" {
			if err != sql.ErrNoRows {
				t.Fatal("unexpected delivery", d.Event, err)
			}
			return
		}
		if err != nil || d.Event != want || !strings.Contains(string(d.Secret), secret) {
			t.Fatal("delivery", d.Event, err)
		}
		check(s.db.FinishDelivery(d, ok, now))
	}
	call(`{"action":"test","name":"notify"}`, 204)
	take("test", false)
	take("", false)
	if !strings.Contains(call("", 200), "failed") {
		t.Fatal("no failed status")
	}
	now = now.Add(time.Minute)
	take("test", true)
	check(s.db.Report(state.Incident{Reason: "Other", Critical: true}, true, now))
	check(s.db.Report(state.Incident{Environment: "lab", Reason: "Warning"}, true, now))
	take("", false)
	s.reportBackup("lab", "test", true, true)
	s.reportBackup("lab", "test", true, true)
	take("opened", true)
	take("", false)
	if body := request(t, s, "incidents", "", user, token, 200).Body.String(); strings.Contains(body, "Other") || !strings.Contains(body, "Scheduled") {
		t.Fatal("scope")
	}
	request(t, s, "incidents", `{"id":1,"environment":"","action":"acknowledge"}`, user, token, 403)
	request(t, s, "incidents", `{"id":1,"environment":"lab","action":"acknowledge"}`, user, token, 404)
	request(t, s, "incidents", `{"id":3,"environment":"lab","action":"silence"}`, user, token, 204)
	check(s.db.Remind(now))
	take("", false)
	now = now.Add(2 * time.Hour)
	check(s.db.Remind(now))
	take("reminder", true)
	request(t, s, "incidents", `{"id":3,"environment":"lab","action":"acknowledge"}`, user, token, 204)
	check(s.db.Remind(now.Add(2 * time.Hour)))
	take("", false)
	s.reportBackup("lab", "test", true, false)
	take("recovered", true)
	call(`{"action":"test","name":"notify"}`, 204)
	call(`{"action":"remove","name":"notify"}`, 204)
	take("", false)
}

func TestEmailDestination(t *testing.T) {
	s, code := newServer(t)
	user, csrf := signIn(t, s, "owner", rand.Text(), code)
	secret := rand.Text()
	payload := fmt.Sprintf(`{"action":"save","name":"notify","kind":"email","email":{"host":"smtp.example.test","port":465,"security":"tls","user":"mail-user","password":%q,"from":"sender@example.test","to":"reader@example.test"}}`, secret)
	request(t, s, "alerts", strings.Replace(payload, "tls", "off", 1), user, csrf, 400)
	request(t, s, "alerts", payload, user, csrf, 204)
	listed := request(t, s, "alerts", "", user, csrf, 200).Body.String() + request(t, s, "audit", "", user, csrf, 200).Body.String()
	if strings.Contains(listed, secret) || strings.Contains(listed, "example.test") || strings.Contains(listed, "mail-user") {
		t.Fatal("SMTP settings disclosed")
	}
	if err := s.db.RotateKey("owner"); err != nil {
		t.Fatal(err)
	}
	request(t, s, "alerts", `{"action":"test","name":"notify"}`, user, csrf, 204)
	d, err := s.db.NextDelivery(time.Now())
	if err != nil || d.Kind != "email" || !strings.Contains(string(d.Secret), secret) {
		t.Fatal("lost SMTP settings")
	}
}

func TestReceiverPermissions(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	token := "123:" + rand.Text()
	request(t, s, "alerts", fmt.Sprintf(`{"action":"save","name":"notify","kind":"telegram","token":%q,"chat":"-1001"}`, token), owner, csrf, 204)
	enable := `{"action":"enable","target":"notify"}`
	request(t, s, "telegram", enable, owner, csrf, 200)
	request(t, s, "telegram", `{"action":"code"}`, owner, csrf, 400)
	receiver, err := s.db.Receiver()
	if err != nil {
		t.Fatal(err)
	}
	receiver.Handle = "fixture_bot"
	if err = s.db.ReceiverStatus(receiver, "connected"); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "operator"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, csrf, 204)
		user, auth := signIn(t, s, role, pass, "")
		request(t, s, "telegram", enable, user, auth, 403)
		request(t, s, "telegram", `{"action":"disable"}`, user, auth, 403)
		if role == "viewer" {
			request(t, s, "telegram", "", user, auth, 403)
			request(t, s, "telegram", `{"action":"code"}`, user, auth, 403)
			continue
		}
		var result struct{ Code string }
		res := request(t, s, "telegram", `{"action":"code"}`, user, auth, 200)
		if json.Unmarshal(res.Body.Bytes(), &result) != nil || len(result.Code) < 20 {
			t.Fatal("missing pairing code")
		}
		view := request(t, s, "telegram", "", user, auth, 200).Body.String()
		audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
		if strings.Contains(view, "notify") || strings.Contains(view+audit, token) || strings.Contains(view+audit, result.Code) {
			t.Fatal("sensitive settings exposed")
		}
		request(t, s, "telegram", `{"action":"unlink"}`, user, auth, 200)
	}
	request(t, s, "telegram", `{"action":"disable"}`, owner, csrf, 200)
	if _, err = s.db.Receiver(); err != sql.ErrNoRows {
		t.Fatal("still enabled")
	}
}

func TestCheckIncidentsSignals(t *testing.T) {
	s, code := newServer(t)
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, csrf, 201)
	if err := s.db.ConfigureAlert("owner", "save", state.AlertTarget{Name: "ops", Kind: "slack"}, []byte(`{"url":"https://ops.example.test/hook"}`)); err != nil {
		t.Fatal(err)
	}

	now := time.Now().Truncate(time.Second)

	// With s.host == nil, checkIncidents still submits the host disk check cleanly.
	s.checkIncidents(t.Context(), now)

	// Set up a healthy HTTP endpoint and an unhealthy HTTP endpoint.
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()
	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer unhealthySrv.Close()

	pHealthy := selfProcessForPort(t, healthySrv.Listener.Addr().(*net.TCPAddr).Port)
	cfgHealthy := state.Config{Kind: "process", Path: pHealthy.Executable, Probe: "http", Health: "/health"}
	if err := s.db.ConfigureApp("owner", "lab", "okapp", cfgHealthy, true); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Transition("owner", state.Application{Environment: "lab", Key: "okapp", Desired: cfgHealthy, Active: &cfgHealthy, Process: pHealthy}, "start"); err != nil {
		t.Fatal(err)
	}

	pBad := selfProcessForPort(t, unhealthySrv.Listener.Addr().(*net.TCPAddr).Port)
	cfgBad := state.Config{Kind: "process", Path: pBad.Executable, Probe: "http", Health: "/health"}
	if err := s.db.ConfigureApp("owner", "lab", "badapp", cfgBad, true); err != nil {
		t.Fatal(err)
	}
	badApp := state.Application{
		Environment: "lab",
		Key:         "badapp",
		Desired:     cfgBad,
		Active:      &cfgBad,
		Process:     pBad,
		Recovery:    state.Recovery{Attempts: 3, Blocked: true},
	}
	if err := s.db.Transition("owner", badApp, "start"); err != nil {
		t.Fatal(err)
	}
	if err := s.db.SaveRecovery(badApp, ""); err != nil {
		t.Fatal(err)
	}

	// Pre-open a memory incident for badapp (Supervision.MemoryMiB == 0 -> should resolve)
	// and a health incident for okapp (now healthy -> should resolve).
	if err := s.db.Report(badApp.MemoryIncident(), true, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Report(state.Incident{Environment: "lab", App: "okapp", Reason: "Application health check failed", Critical: true}, true, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Drain pre-seeded opened deliveries.
	for {
		d, err := s.db.NextDelivery(now)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.FinishDelivery(d, true, now); err != nil {
			t.Fatal(err)
		}
	}

	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)

	// Cancelled context must return promptly without opening new app incidents.
	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	s.checkIncidents(cancelledCtx, now)
	if _, err := s.db.NextDelivery(now); err != sql.ErrNoRows {
		t.Fatalf("expected no deliveries when checkIncidents context is cancelled, got %v", err)
	}

	// Active sweep opens restart-limit + health failure for badapp and resolves memory + okapp health.
	s.checkIncidents(t.Context(), now)

	gotEvents := make(map[string]string)
	for {
		d, err := s.db.NextDelivery(now)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		gotEvents[d.App+"|"+d.Reason] = d.Event
		if err := s.db.FinishDelivery(d, true, now); err != nil {
			t.Fatal(err)
		}
	}

	wantEvents := map[string]string{
		"badapp|Process restart limit reached":     "opened",
		"badapp|Application health check failed":   "opened",
		"badapp|" + badApp.MemoryIncident().Reason: "recovered",
		"okapp|Application health check failed":    "recovered",
	}
	for k, want := range wantEvents {
		if got := gotEvents[k]; got != want {
			t.Fatalf("signal %q: expected event %q, got %q (all=%v)", k, want, got, gotEvents)
		}
	}
}

const incidentQueryDriverName = "sqlite-incident-query-recorder"

var (
	registerIncidentQueryDriverOnce sync.Once
	incidentQueriesMu               sync.Mutex
	incidentRecordedQueries         []string
)

type incidentQueryDriver struct {
	base sqlite.Driver
}

func (d *incidentQueryDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &incidentQueryConn{Conn: c}, nil
}

type incidentQueryConn struct {
	driver.Conn
}

func (c *incidentQueryConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	incidentQueriesMu.Lock()
	incidentRecordedQueries = append(incidentRecordedQueries, query)
	incidentQueriesMu.Unlock()
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *incidentQueryConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *incidentQueryConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, query)
	}
	return c.Conn.Prepare(query)
}

func (c *incidentQueryConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

func TestCheckIncidentsNoPerAppExistsQueries(t *testing.T) {
	registerIncidentQueryDriverOnce.Do(func() {
		sql.Register(incidentQueryDriverName, &incidentQueryDriver{})
	})

	runSweep := func(t *testing.T, appCount int) []string {
		t.Helper()
		t.Setenv("NEOSCO_BLOCK_SIZE", "64")
		db, err := state.OpenDriver(filepath.Join(t.TempDir(), "data"), "", incidentQueryDriverName)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		if err := db.Claim(state.Account{Username: "owner", Salt: make([]byte, 16), Hash: make([]byte, 32)}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
			t.Fatal(err)
		}
		siteDir := t.TempDir()
		for i := 0; i < appCount; i++ {
			key := fmt.Sprintf("app-%03d", i)
			cfg := state.Config{Kind: "static", Path: siteDir}
			if err := db.ConfigureApp("owner", "lab", key, cfg, true); err != nil {
				t.Fatal(err)
			}
		}
		s, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
		if err != nil {
			t.Fatal(err)
		}
		h, err := hosting.New(db, "example.test")
		if err != nil {
			t.Fatal(err)
		}
		s.WithHost(h)

		now := time.Now().Truncate(time.Second)
		// Warm up once so any one-time initialization queries are excluded.
		s.checkIncidents(t.Context(), now)

		incidentQueriesMu.Lock()
		incidentRecordedQueries = nil
		incidentQueriesMu.Unlock()

		s.checkIncidents(t.Context(), now.Add(time.Minute))

		incidentQueriesMu.Lock()
		queries := append([]string(nil), incidentRecordedQueries...)
		incidentQueriesMu.Unlock()
		return queries
	}

	queries10 := runSweep(t, 10)
	queries50 := runSweep(t, 50)

	var batchScans int
	for _, q := range queries50 {
		if strings.Contains(q, "SELECT EXISTS(SELECT 1 FROM incidents WHERE environment=?") {
			t.Fatalf("regression: checkIncidents issued per-application SELECT EXISTS query: %s", q)
		}
		if strings.Contains(q, "SELECT environment,app,reason FROM incidents WHERE resolved=0") {
			batchScans++
		}
	}
	if batchScans != 1 {
		t.Fatalf("expected exactly 1 covering-index incident scan in checkIncidents, got %d (queries=%v)", batchScans, queries50)
	}
	if len(queries50) != len(queries10) {
		t.Fatalf("expected constant query count across app counts, got %d queries for 10 apps and %d queries for 50 apps", len(queries10), len(queries50))
	}
}
