package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

const host = "127.0.0.1:20000"

func newServer(t *testing.T) (*Server, string) {
	t.Helper()
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	code := rand.Text()
	s, err := New(db, host, "test", code, func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		t.Fatal(err)
	}
	return s, code
}

func request(t *testing.T, s *Server, endpoint, body, cookie, csrf string, want int) *httptest.ResponseRecorder {
	t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "http://"+host+api+endpoint, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	r.Header.Set("Cookie", cookie)
	r.Header.Set("X-CSRF-Token", csrf)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s: status %d, want %d", endpoint, w.Code, want)
	}
	return w
}

func TestSetupSessionAndEnvironment(t *testing.T) {
	s, code := newServer(t)
	password := rand.Text()
	credentials := fmt.Sprintf(`{"username":"alice","password":%q}`, password)
	setup := fmt.Sprintf(`{"username":"alice","password":%q,"setupCode":%q}`, password, code)
	request(t, s, "overview", "", "", "", 401)
	request(t, s, "setup", credentials, "", "", 401)
	w := request(t, s, "setup", setup, "", "", 204)
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie protection missing")
	}
	sessionCookie := cookie.Name + "=" + cookie.Value
	request(t, s, "setup", setup, "", "", 409)
	w = request(t, s, "session", "", sessionCookie, "", 200)
	var info struct {
		Username, CSRF string
		SetupRequired  bool
	}
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || info.CSRF == "" || info.Username != "alice" || info.SetupRequired {
		t.Fatal("invalid session")
	}
	for _, secret := range []string{password, code, cookie.Value} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("credential leaked")
		}
	}
	add := func(body, token string, want int) { request(t, s, "environments", body, sessionCookie, token, want) }
	env := `{"name":"Local testing","key":"test"}`
	add(env, "", 403)
	add(`{"name":"Test","key":"../bad"}`, info.CSRF, 400)
	add(env+"{}", info.CSRF, 400)
	add(env, info.CSRF, 201)
	add(env, info.CSRF, 409)
	w = request(t, s, "overview", "", sessionCookie, "", 200)
	if !strings.Contains(w.Body.String(), "Local testing") {
		t.Fatal("environment missing")
	}
	request(t, s, "logout", "{}", sessionCookie, info.CSRF, 204)
	request(t, s, "overview", "", sessionCookie, "", 401)
	request(t, s, "login", strings.Replace(credentials, password, "bogus", 1), "", "", 401)
	w = request(t, s, "login", credentials, "", "", 204)
	cookie = w.Result().Cookies()[0]
	s.sessions[cookie.Value] = session{user: "alice", until: time.Now().Add(-time.Minute)}
	request(t, s, "overview", "", cookie.Name+"="+cookie.Value, "", 401)
}

func TestRejectForeignRequests(t *testing.T) {
	s, _ := newServer(t)
	for _, tc := range []struct{ host, origin string }{
		{host, "http://other.invalid"}, {host, ""}, {"other.invalid", "http://" + host},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+api+"setup", nil)
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("host=%s origin=%s: %d", tc.host, tc.origin, w.Code)
		}
	}
}

func TestLimitAttempts(t *testing.T) {
	s, _ := newServer(t)
	for range 5 {
		request(t, s, "setup", "{}", "", "", 401)
	}
	request(t, s, "setup", "{}", "", "", 429)
}

func TestReadinessAndCachePolicy(t *testing.T) {
	s, code := newServer(t)
	for _, path := range []string{Base, Base + "readyz"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "http://"+host+path, nil))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), code) {
			t.Fatal("unsafe response for", path)
		}
		if path == Base+"readyz" && !strings.Contains(w.Body.String(), `"version":"test"`) {
			t.Fatal("missing version")
		}
	}
}
