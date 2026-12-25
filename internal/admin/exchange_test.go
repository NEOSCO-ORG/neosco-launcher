package admin

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOneTimeLoginExchange(t *testing.T) {
	s, code := newServer(t)
	s.WithLocalToken("local-secret")
	postLink := func(token, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+host+api+"login-link", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("X-Neosco-Local-Token", token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := postLink("local-secret", "{}"); w.Code != 409 {
		t.Fatal("setup required response", w.Code, w.Body.String())
	}
	signIn(t, s, "owner", rand.Text(), code)
	for _, tc := range []struct {
		token string
		body  string
		want  int
	}{
		{"", "{}", 401},
		{"wrong", "{}", 401},
		{"local-secret", `{"extra":true}`, 400},
	} {
		if w := postLink(tc.token, tc.body); w.Code != tc.want {
			t.Fatal("login-link validation", tc, w.Code, w.Body.String())
		}
	}
	valid := postLink("local-secret", "{}")
	if valid.Code != 200 {
		t.Fatal("login-link failed", valid.Code, valid.Body.String())
	}
	var link struct {
		URL     string
		Expires int64
	}
	if err := json.Unmarshal(valid.Body.Bytes(), &link); err != nil || link.URL == "" || link.Expires <= time.Now().Unix() || link.Expires > time.Now().Add(65*time.Second).Unix() {
		t.Fatal("login-link response", valid.Body.String(), err)
	}
	parsed, err := url.Parse(link.URL)
	if err != nil || parsed.Host != host || !strings.HasPrefix(parsed.Path, Base+"login") || parsed.Query().Get("token") == "" {
		t.Fatal("login-link URL", link.URL, err)
	}
	get := func(raw string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", raw, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	exchanged := get(link.URL)
	if exchanged.Code != 303 || exchanged.Header().Get("Location") != Base || exchanged.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("exchange response", exchanged.Code, exchanged.Header())
	}
	cookies := exchanged.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("exchange cookie", cookies)
	}
	session := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	session.RemoteAddr = "127.0.0.1:12345"
	session.AddCookie(cookies[0])
	sessionW := httptest.NewRecorder()
	s.ServeHTTP(sessionW, session)
	if sessionW.Code != 200 || !strings.Contains(sessionW.Body.String(), `"username":"owner"`) {
		t.Fatal("exchanged session", sessionW.Code, sessionW.Body.String())
	}
	if replay := get(link.URL); replay.Code != 401 {
		t.Fatal("login link reused", replay.Code)
	}
	expiredLink := postLink("local-secret", "{}")
	if expiredLink.Code != 200 {
		t.Fatal("second login link", expiredLink.Code, expiredLink.Body.String())
	}
	if err = json.Unmarshal(expiredLink.Body.Bytes(), &link); err != nil {
		t.Fatal(err)
	}
	parsed, _ = url.Parse(link.URL)
	token := parsed.Query().Get("token")
	s.stateMu.Lock()
	entry := s.links[token]
	entry.until = time.Now().Add(-time.Second)
	s.links[token] = entry
	s.stateMu.Unlock()
	if expired := get(link.URL); expired.Code != 401 {
		t.Fatal("expired login link accepted", expired.Code)
	}
}
