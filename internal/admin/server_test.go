package admin

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"net/http"
	"net/http/httptest"
	"os"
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

func TestHostMismatchExplainsConsoleOnly(t *testing.T) {
	s, _ := newServer(t)
	for _, path := range []string{Base, api + "session"} {
		r := httptest.NewRequest("GET", "http://localhost:20000"+path, nil)
		r.Header.Set("Accept", "text/html")
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 || (path == Base) != strings.Contains(w.Body.String(), "startup output") || (path != Base) != json.Valid(w.Body.Bytes()) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
}
func TestEmbeddedFavicon(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "data"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	icon := []byte("\x89PNG\r\n\x1a\nfavicon")
	s, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{
		"index.html":  {Data: []byte("test")},
		"favicon.png": {Data: icon},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://"+host+Base+"favicon.png", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), icon) || w.Header().Get("Cache-Control") != "public, max-age=86400" {
		t.Fatal("favicon response", w.Code, w.Body.Bytes(), w.Header())
	}
}

func request(t *testing.T, s *Server, endpoint, body, cookie, csrf string, want int) *httptest.ResponseRecorder {
	t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "http://"+host+api+endpoint, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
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
	if res := request(t, s, "setup", credentials, "", "", 401); !strings.Contains(res.Body.String(), "setup_code") {
		t.Fatal("missing setup guidance")
	}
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
		r.RemoteAddr = "127.0.0.1:12345"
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
	res := request(t, s, "setup", "{}", "", "", 429)
	if res.Header().Get("RateLimit-Limit") != "5" || res.Header().Get("RateLimit-Remaining") != "0" || res.Header().Get("Retry-After") == "" || res.Header().Get("RateLimit-Reset") != res.Header().Get("Retry-After") {
		t.Fatal("lockout headers")
	}
}

func TestReadinessAndCachePolicy(t *testing.T) {
	s, code := newServer(t)
	for _, path := range []string{Base, Base + "readyz"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://"+host+path, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		s.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), code) {
			t.Fatal("unsafe response for", path)
		}
		if path == Base+"readyz" && !strings.Contains(w.Body.String(), `"version":"test"`) {
			t.Fatal("missing version")
		}
	}
}

func signIn(t *testing.T, s *Server, username, password, code string) (string, string) {
	t.Helper()
	route := "login"
	if code != "" {
		route = "setup"
	}
	w := request(t, s, route, fmt.Sprintf(`{"username":%q,"password":%q,"setupCode":%q}`, username, password, code), "", "", 204)
	c := w.Result().Cookies()[0]
	cookie := c.Name + "=" + c.Value
	var info struct{ CSRF string }
	if err := json.Unmarshal(request(t, s, "session", "", cookie, "", 200).Body.Bytes(), &info); err != nil || info.CSRF == "" {
		t.Fatal("missing session")
	}
	return cookie, info.CSRF
}

func TestPermissionsAndRevocation(t *testing.T) {
	s, code := newServer(t)
	owner, token := signIn(t, s, "owner", rand.Text(), code)
	for _, key := range []string{"lab", "other", "hidden"} {
		request(t, s, "environments", fmt.Sprintf(`{"key":%q,"name":%q}`, key, key), owner, token, 201)
	}
	pass := rand.Text()
	body := fmt.Sprintf(`{"create":true,"username":"dev","password":%q,"roles":{"lab":"admin","other":"viewer"}}`, pass)
	request(t, s, "users", body, owner, token, 204)
	request(t, s, "users", body, owner, token, 409)
	request(t, s, "users", `{"username":"owner","disabled":true}`, owner, token, 400)
	c, csrf := signIn(t, s, "dev", pass, "")
	for _, path := range []string{"users", "audit"} {
		request(t, s, path, "", c, csrf, 403)
	}
	request(t, s, "users", `{"username":"dev","global":true}`, c, csrf, 403)
	request(t, s, "environments", "{}", c, csrf, 403)
	for _, key := range []string{"hidden", "other"} {
		request(t, s, "environments/"+key+"/rename", `{"name":"blocked"}`, c, csrf, 403)
	}
	request(t, s, "environments/lab/rename", `{"name":"visible"}`, c, csrf, 204)
	data := request(t, s, "overview", "", c, csrf, 200).Body.String()
	if strings.Contains(data, "hidden") || !strings.Contains(data, "visible") || !strings.Contains(data, "other") {
		t.Fatal("incorrect visibility")
	}
	request(t, s, "users", `{"username":"dev","disabled":true}`, owner, token, 204)
	request(t, s, "overview", "", c, csrf, 401)
	request(t, s, "login", fmt.Sprintf(`{"username":"dev","password":%q}`, pass), "", "", 401)
	for _, p := range []string{"users", "audit"} {
		text := request(t, s, p, "", owner, token, 200).Body.String()
		if strings.Contains(text, pass) || strings.Contains(text, "hash") || strings.Contains(text, "salt") {
			t.Fatal("credentials disclosed")
		}
	}
}

func TestEnrollmentAndRecovery(t *testing.T) {
	s, code := newServer(t)
	pass := rand.Text()
	cookie, csrf := signIn(t, s, "owner", pass, code)
	other, _ := signIn(t, s, "owner", pass, "")
	request(t, s, "totp/start", "{}", cookie, csrf, 400)
	request(t, s, "totp/start", fmt.Sprintf(`{"password":%q}`, pass), cookie, csrf, 200)
	request(t, s, "totp/confirm", `{"code":"bad"}`, cookie, csrf, 400)
	c, _ := http.ParseCookie(cookie)
	v := s.sessions[c[0].Value]
	v.seed = []byte("12345678901234567890")
	// Use the same clock as the session while verifying an independently generated code.
	mac := hmac.New(sha1.New, v.seed)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()/30)))
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[19]&15:]) & 0x7fffffff
	s.sessions[c[0].Value] = v
	w := request(t, s, "totp/confirm", fmt.Sprintf(`{"code":"%06d"}`, n%1000000), cookie, csrf, 200)
	var reply struct{ Codes []string }
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || len(reply.Codes) != 10 {
		t.Fatal("missing recovery codes")
	}
	request(t, s, "overview", "", other, "", 401)
	request(t, s, "overview", "", cookie, "", 200)
	credentials := fmt.Sprintf(`{"username":"owner","password":%q}`, pass)
	request(t, s, "login", credentials, "", "", 401)
	login := fmt.Sprintf(`{"username":"owner","password":%q,"code":%q}`, pass, reply.Codes[0])
	request(t, s, "login", login, "", "", 204)
	request(t, s, "login", login, "", "", 401)
	if err := Recover(s.db, "owner", rand.Text()); err != nil {
		t.Fatal(err)
	}
	request(t, s, "overview", "", cookie, "", 401)
	_, u, err := s.db.Lookup("owner")
	if err != nil || u.TOTP {
		t.Fatal("local recovery failed")
	}
}

func TestApplicationPermissions(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, token := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, token, 201)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "index.html"), []byte("site"), 0600); err != nil {
		t.Fatal(err)
	}
	path := "environments/lab/apps"
	body := fmt.Sprintf(`{"key":"site","create":true,"config":{"kind":"static","path":%q}}`, dir)
	request(t, s, path, body, owner, token, 204)
	if err = s.db.SetDisplayName("owner", "lab", "site", "Main site"); err != nil {
		t.Fatal(err)
	}
	request(t, s, "environments", `{"name":"Hidden","key":"hidden"}`, owner, token, 201)
	if err = s.db.ConfigureApp("owner", "hidden", "restricted", state.Config{Kind: "static", Path: dir}, true); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"viewer", "operator", "admin"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, token, 204)
		c, csrf := signIn(t, s, role, pass, "")
		overview := request(t, s, "overview", "", c, csrf, 200).Body.String()
		if !strings.Contains(overview, `"apps":[{"status":"Stopped","key":"site","displayName":"Main site"}]`) || strings.Contains(overview, "restricted") || strings.Contains(overview, "hidden") || strings.Contains(overview, dir) {
			t.Fatalf("unexpected app directory for %s", role)
		}
		request(t, s, path, body, c, csrf, 403)
		request(t, s, "environments/hidden/apps", "", c, csrf, 403)
		request(t, s, "environments/hidden/deploy", "{}", c, csrf, 403)
		request(t, s, "environments/lab/deploy", `{"app":"site","create":true}`, c, csrf, 403)
		request(t, s, "environments/lab/deploy", `{"app":"site","inspectDefaults":true}`, c, csrf, 403)
		request(t, s, "environments/lab/deploy", `{"app":"site","useDefaults":["args"]}`, c, csrf, 403)
		if role == "viewer" {
			request(t, s, "environments/lab/deploy", `{"app":"site"}`, c, csrf, 403)
		}
		var listing struct{ Apps []map[string]any }
		raw := request(t, s, path, "", c, csrf, 200).Body.Bytes()
		if err = json.Unmarshal(raw, &listing); err != nil || len(listing.Apps) != 1 {
			t.Fatal("invalid application response", err)
		}
		row := listing.Apps[0]
		for _, field := range []string{"desired", "secrets", "fileVariables", "history", "supervision"} {
			if _, ok := row[field]; ok {
				t.Fatalf("host configuration leaked through %s", field)
			}
		}
		if row["desiredState"] != "stopped" || row["observedState"] != "stopped" || strings.Contains(string(raw), "index.html") {
			t.Fatal("unexpected public state")
		}
		status := 204
		if role == "viewer" {
			status = 403
		}
		request(t, s, path+"/site/start", "{}", c, csrf, status)
		deniedRestart := 409
		if role == "viewer" {
			deniedRestart = 403
		}
		request(t, s, path+"/site/restart", "{}", c, csrf, deniedRestart)
		request(t, s, "environments/hidden/apps/site/restart", "{}", c, csrf, 403)
		request(t, s, "environments/hidden/lifecycle", `{"action":"start"}`, c, csrf, 403)
		expected := 200
		if role == "viewer" {
			expected = 403
		}
		request(t, s, "environments/lab/lifecycle", `{"action":"restart","downtime":true}`, c, csrf, expected)
		request(t, s, path+"/site/stop", "{}", c, csrf, status)
	}
}

func TestStableOnlyCannotBeBypassed(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, token := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Example","key":"lab","stableOnly":true}`, owner, token, 201)
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"dev","password":%q,"create":true,"roles":{"lab":"admin"}}`, pass), owner, token, 204)
	c, csrf := signIn(t, s, "dev", pass, "")
	request(t, s, "environments/lab/rename", `{"name":"Other","stableOnly":false}`, c, csrf, 403)
	request(t, s, "environments/lab/rename", `{"name":"Other"}`, c, csrf, 204)
	for _, body := range []string{`{"app":"site","channel":"preview-123"}`, `{"app":"site","channel":"staging","rollback":1}`} {
		w := request(t, s, "environments/lab/deploy", body, owner, token, 422)
		if !strings.Contains(w.Body.String(), "stable releases only") {
			t.Fatal("policy missing")
		}
	}
	request(t, s, "environments/lab/rename", `{"name":"Other","stableOnly":false}`, owner, token, 204)
	if err = s.db.CheckChannel("lab", "staging"); err != nil {
		t.Fatal(err)
	}
}

func TestSharedPermissions(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, token := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, token, 201)
	if err = s.db.ConfigureApp("owner", "lab", "worker", state.Config{Kind: "process"}, true); err != nil {
		t.Fatal(err)
	}
	value := rand.Text()
	request(t, s, "shared-secrets", fmt.Sprintf(`{"name":"APP_KEY","value":%q,"environments":["lab"]}`, value), owner, token, 204)
	request(t, s, "shared-secrets", fmt.Sprintf(`{"name":"PRIVATE_KEY","value":%q}`, rand.Text()), owner, token, 204)
	for _, role := range []string{"viewer", "operator", "admin"} {
		pass := rand.Text()
		request(t, s, "users", fmt.Sprintf(`{"username":%q,"password":%q,"create":true,"roles":{"lab":%q}}`, role, pass, role), owner, token, 204)
		user, csrf := signIn(t, s, role, pass, "")
		request(t, s, "shared-secrets", "", user, csrf, 403)
		request(t, s, "shared-secrets", "{}", user, csrf, 403)
		request(t, s, "environments/hidden/shared-secrets", "", user, csrf, 403)
		status := 403
		if role == "admin" {
			status = 204
		}
		request(t, s, "environments/lab/apps/worker/shared-secrets", `{"name":"APP_KEY"}`, user, csrf, status)
		if role != "admin" {
			request(t, s, "environments/lab/shared-secrets", "", user, csrf, 403)
			continue
		}
		request(t, s, "environments/lab/apps/worker/shared-secrets", `{"name":"PRIVATE_KEY"}`, user, csrf, 404)
		scoped := request(t, s, "environments/lab/shared-secrets", "", user, csrf, 200).Body.String()
		if strings.Contains(scoped, "PRIVATE_KEY") || strings.Contains(scoped, "revision") || strings.Contains(scoped, value) || !strings.Contains(scoped, "worker") {
			t.Fatal("incorrect scope")
		}
	}
	for _, path := range []string{"shared-secrets", "audit", "environments/lab/apps"} {
		if strings.Contains(request(t, s, path, "", owner, token, 200).Body.String(), value) {
			t.Fatal("shared value disclosed")
		}
	}
}

func TestFullProcessVariableRequest(t *testing.T) {
	s, code := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	owner, token := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"name":"Lab","key":"lab"}`, owner, token, 201)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	variables := make(map[string]string)
	for i := 0; i < 64; i++ {
		variables[fmt.Sprintf("VALUE%d", i)] = strings.Repeat("<", 4096)
	}
	config := state.Config{Kind: "process", Path: exe, Probe: "process", Variables: variables}
	body, err := json.Marshal(map[string]any{"key": "worker", "create": true, "config": config})
	if err != nil {
		t.Fatal(err)
	}
	request(t, s, "environments/lab/apps", string(body), owner, token, 204)
}
