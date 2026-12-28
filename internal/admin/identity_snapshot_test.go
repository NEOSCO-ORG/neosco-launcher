package admin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type syncRecorder struct {
	mu     sync.Mutex
	header http.Header
	code   int
	buf    strings.Builder
}

func newSyncRecorder() *syncRecorder {
	return &syncRecorder{header: make(http.Header)}
}

func (w *syncRecorder) Header() http.Header { return w.header }
func (w *syncRecorder) WriteHeader(code int) {
	w.mu.Lock()
	if w.code == 0 {
		w.code = code
	}
	w.mu.Unlock()
}
func (w *syncRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.buf.Write(p)
}
func (w *syncRecorder) Flush() {}
func (w *syncRecorder) Body() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func setupAdminUser(t *testing.T, s *Server, code string) (cookie, csrf string) {
	t.Helper()
	password := rand.Text()
	body := fmt.Sprintf(`{"username":"owner","password":%q,"setupCode":%q}`, password, code)
	r := httptest.NewRequest("POST", "http://"+host+api+"setup", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("setup failed: %d %s", w.Code, w.Body.String())
	}
	c := w.Result().Cookies()[0]
	cookie = c.Name + "=" + c.Value

	sessReq := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	sessReq.RemoteAddr = "127.0.0.1:12345"
	sessReq.Header.Set("Cookie", cookie)
	sessW := httptest.NewRecorder()
	s.ServeHTTP(sessW, sessReq)
	var info struct{ CSRF string }
	if err := json.Unmarshal(sessW.Body.Bytes(), &info); err != nil || info.CSRF == "" {
		t.Fatalf("session info failed: %d %s", sessW.Code, sessW.Body.String())
	}
	return cookie, info.CSRF
}

func loginUser(t *testing.T, s *Server, username, password string) string {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	r := httptest.NewRequest("POST", "http://"+host+api+"login", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("login(%s) failed: %d %s", username, w.Code, w.Body.String())
	}
	c := w.Result().Cookies()[0]
	return c.Name + "=" + c.Value
}

func TestIdentitySnapshotZeroQueriesOnAuthAndSSE(t *testing.T) {
	s, code, _ := newBatchTestServer(t)
	cookie, _ := setupAdminUser(t, s, code)

	// 1. Server.current executes zero SQLite queries.
	req := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Cookie", cookie)
	queryCounter.Store(0)
	v := s.current(req)
	if v.user != "owner" {
		t.Fatalf("current returned %+v", v)
	}
	if q := queryCounter.Load(); q != 0 {
		t.Fatalf("Server.current executed %d SQLite queries, want 0", q)
	}

	// 2. Server.sessionInfo executes zero SQLite queries.
	queryCounter.Store(0)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("sessionInfo status %d: %s", w.Code, w.Body.String())
	}
	if q := queryCounter.Load(); q != 0 {
		t.Fatalf("Server.sessionInfo executed %d SQLite queries, want 0", q)
	}

	// 3. Server.launcherEvents and Server.trafficEvents execute zero SQLite
	// queries across a full 2-second keepalive tick.
	queryCounter.Store(0)
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	eventsRec := newSyncRecorder()
	trafficRec := newSyncRecorder()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		r := httptest.NewRequest("GET", "http://"+host+api+"events", nil).WithContext(ctx)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Cookie", cookie)
		s.ServeHTTP(eventsRec, r)
	}()
	go func() {
		defer wg.Done()
		r := httptest.NewRequest("GET", "http://"+host+api+"traffic/events", nil).WithContext(ctx)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Cookie", cookie)
		s.ServeHTTP(trafficRec, r)
	}()
	wg.Wait()

	if !strings.Contains(eventsRec.Body(), ": keepalive\n\n") {
		t.Fatalf("expected launcherEvents keepalive after 2s tick, got %q", eventsRec.Body())
	}
	if !strings.Contains(trafficRec.Body(), ": connected\n\n") {
		t.Fatalf("expected trafficEvents output, got %q", trafficRec.Body())
	}
	if q := queryCounter.Load(); q != 0 {
		t.Fatalf("SSE streams executed %d SQLite queries across 2s keepalive, want 0", q)
	}
}

func TestIdentitySnapshotImmediateRevocationAPIAndSSE(t *testing.T) {
	s, code, _ := newBatchTestServer(t)
	s.hashFn = func(password string, salt []byte) []byte {
		return []byte(password + string(salt))
	}
	_, _ = setupAdminUser(t, s, code)

	if _, err := s.db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.CreateEnvironment("owner", "other", "Other"); err != nil {
		t.Fatal(err)
	}

	userPass := "test-password-12345"
	salt := []byte("0123456789abcdef")
	if err := s.db.ConfigureUser("owner", state.Identity{
		Username: "ops",
		Roles:    map[string]string{"lab": "admin", "other": "viewer"},
	}, &state.Account{
		Username: "ops",
		Salt:     salt,
		Hash:     s.hashFn(userPass, salt),
	}, true); err != nil {
		t.Fatal(err)
	}

	checkSessionActive := func(cookie string) bool {
		r := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Cookie", cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var info struct {
			Username string            `json:"username"`
			Roles    map[string]string `json:"roles"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
			t.Fatalf("decode session: %v", err)
		}
		return info.Username != ""
	}

	assertRevokedOnAPIAndSSE := func(name string, cookie string, mutate func()) {
		t.Helper()
		sseCtx, sseCancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer sseCancel()
		sseDone := make(chan struct{})
		go func() {
			defer close(sseDone)
			r := httptest.NewRequest("GET", "http://"+host+api+"events", nil).WithContext(sseCtx)
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Cookie", cookie)
			s.ServeHTTP(newSyncRecorder(), r)
		}()
		// Give the SSE handler time to establish the stream.
		time.Sleep(50 * time.Millisecond)

		mutate()

		if checkSessionActive(cookie) {
			t.Fatalf("%s: session remained active on next API request", name)
		}
		select {
		case <-sseDone:
			if sseCtx.Err() != nil {
				t.Fatalf("%s: SSE stream timed out instead of closing on revocation", name)
			}
		case <-time.After(3500 * time.Millisecond):
			t.Fatalf("%s: SSE stream did not terminate within one 2-second tick", name)
		}
	}

	// 1. Changing roles revokes active session immediately on API and SSE.
	cookie := loginUser(t, s, "ops", userPass)
	assertRevokedOnAPIAndSSE("role change", cookie, func() {
		if err := s.db.ConfigureUser("owner", state.Identity{
			Username: "ops",
			Roles:    map[string]string{"lab": "operator", "other": "viewer"},
		}, nil, false); err != nil {
			t.Fatal(err)
		}
	})

	// 2. Disabling user revokes active session immediately on API and SSE.
	cookie = loginUser(t, s, "ops", userPass)
	assertRevokedOnAPIAndSSE("disable user", cookie, func() {
		if err := s.db.ConfigureUser("owner", state.Identity{
			Username: "ops",
			Disabled: true,
			Roles:    map[string]string{"lab": "operator", "other": "viewer"},
		}, nil, false); err != nil {
			t.Fatal(err)
		}
	})

	// Re-enable ops for TOTP and DeleteEnvironment checks.
	if err := s.db.ConfigureUser("owner", state.Identity{
		Username: "ops",
		Disabled: false,
		Roles:    map[string]string{"lab": "admin", "other": "viewer"},
	}, nil, false); err != nil {
		t.Fatal(err)
	}

	// 3. Toggling TOTP (Enroll) revokes active session immediately on API and SSE.
	seed := []byte("12345678901234567890")
	now := time.Unix(59, 0)
	cookie = loginUser(t, s, "ops", userPass)
	var recoveryCodes []string
	assertRevokedOnAPIAndSSE("totp enroll", cookie, func() {
		var err error
		recoveryCodes, err = s.db.Enroll("ops", seed, "287082", now)
		if err != nil {
			t.Fatal(err)
		}
	})

	// Disable TOTP so we can test DeleteEnvironment role cascade on a live session.
	if err := s.db.ConsumeFactor("ops", recoveryCodes[0], time.Unix(1111111109, 0), true); err != nil {
		t.Fatal(err)
	}

	// 4. DeleteEnvironment immediately drops the deleted environment role from
	// the live session without invalidating the session.
	cookie = loginUser(t, s, "ops", userPass)
	if err := s.db.DeleteEnvironment("owner", "lab"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Cookie", cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	var info struct {
		Username string            `json:"username"`
		Roles    map[string]string `json:"roles"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Username != "ops" {
		t.Fatalf("expected ops session to remain valid after DeleteEnvironment, got %+v", info)
	}
	if _, hasLab := info.Roles["lab"]; hasLab {
		t.Fatalf("deleted environment role still present in sessionInfo: %+v", info.Roles)
	}
	if info.Roles["other"] != "viewer" {
		t.Fatalf("remaining environment role missing: %+v", info.Roles)
	}
}
