package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScopedDiscoveryAndIndex(t *testing.T) {
	s, code := newServer(t)
	cookie, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, cookie, csrf, 201)
	read, wide := rand.Text(), rand.Text()
	var sequence atomic.Int64
	sequence.Store(2)
	var tamper, redirect atomic.Bool
	var hits atomic.Int32
	external := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer external.Close()
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/login" {
			if r.Method != "POST" {
				t.Error("wrong exchange method")
			}
			json.NewEncoder(w).Encode(map[string]string{"access_token": read})
			return
		}
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+read && auth != "Bearer "+wide {
			w.WriteHeader(401)
			return
		}
		if redirect.Load() {
			http.Redirect(w, r, external.URL, 307)
			return
		}
		switch r.URL.Path {
		case "/api/v1/repositories":
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"items":[{"key":"other"}],"pagination":{"page":1,"total_pages":2}}`)
			} else {
				fmt.Fprint(w, `{"items":[{"key":"shared"}],"pagination":{"page":2,"total_pages":2}}`)
			}
		case "/api/v1/repositories/other/download/catalog.json":
			if auth != "Bearer "+wide {
				w.WriteHeader(403)
				return
			}
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/api/v1/repositories/shared/download/catalog.json":
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable","staging","preview-abc"]}`)
		case "/api/v1/repositories/shared/download/stable/index.json":
			path := "objects/file.zip"
			if tamper.Load() {
				path = "objects/edited.zip"
			}
			fmt.Fprintf(w, `{"schemaVersion":1,"channel":"stable","sequence":%d,"generatedAt":"2026-01-01T00:00:00Z","artifacts":[{"component":"service","version":"1.2.0","os":"linux","arch":"amd64","size":123,"sha256":%q,"path":%q}]}`, sequence.Load(), strings.Repeat("a", 64), path)
		default:
			t.Error("unexpected remote request", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer remote.Close()
	s.transport = remote.Client().Transport
	base := "environments/lab/sources"
	save := func(token string, want int) string {
		body := fmt.Sprintf(`{"name":"builds","url":%q,"token":%q}`, remote.URL, token)
		return request(t, s, base, body, cookie, csrf, want).Body.String()
	}
	save(rand.Text(), 422)
	if !strings.Contains(save(wide, 200), "other") {
		t.Fatal("missing granted catalog")
	}
	body := fmt.Sprintf(`{"name":"builds","url":%q,"username":"reader","password":%q}`, remote.URL, rand.Text())
	result := request(t, s, base, body, cookie, csrf, 200).Body.String()
	if strings.Contains(result, "other") || !strings.Contains(result, "preview-abc") {
		t.Fatal("catalog filtering")
	}
	check := func(route string, status int) string {
		response := request(t, s, base+route, "", cookie, csrf, status).Body.String()
		if strings.Contains(response, read) || strings.Contains(response, wide) {
			t.Fatal("credential leaked")
		}
		return response
	}
	check("", 200)
	check("/builds/other/stable", 403)
	check("/builds/absent/stable", 403)
	check("/builds/shared/unknown", 403)
	path := "/builds/shared/stable"
	if !strings.Contains(check(path, 200), "1.2.0") {
		t.Fatal("release missing")
	}
	check(path, 200)
	sequence.Store(1)
	check(path, 409)
	sequence.Store(2)
	tamper.Store(true)
	check(path, 409)
	sequence.Store(3)
	check(path, 200)
	redirect.Store(true)
	check("/builds", 422)
	if hits.Load() != 0 {
		t.Fatal("followed redirect")
	}
	pass := rand.Text()
	request(t, s, "users", fmt.Sprintf(`{"username":"viewer","password":%q,"create":true,"roles":{"lab":"viewer"}}`, pass), cookie, csrf, 204)
	viewer, token := signIn(t, s, "viewer", pass, "")
	request(t, s, base, "", viewer, token, 403)
	request(t, s, base+path, "", viewer, token, 403)
	request(t, s, base, body, viewer, token, 403)
}

func TestCatalogDiagnostics(t *testing.T) {
	s, code := newServer(t)
	cookie, csrf := signIn(t, s, "owner", rand.Text(), code)
	request(t, s, "environments", `{"key":"lab","name":"Lab"}`, cookie, csrf, 201)
	var mode atomic.Int32
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/repositories" {
			fmt.Fprint(w, `{"items":[{"key":"hidden"}],"pagination":{"page":1,"total_pages":1}}`)
			return
		}
		switch mode.Load() {
		case 0:
			w.WriteHeader(404)
		case 1:
			fmt.Fprint(w, `{"schemaVersion":1,"channels":[]}`)
		case 2:
			w.WriteHeader(403)
		case 3:
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		}
	}))
	defer remote.Close()
	s.transport = remote.Client().Transport
	base := "environments/lab/sources"
	request(t, s, base, fmt.Sprintf(`{"name":"builds","url":%q,"token":%q}`, remote.URL, rand.Text()), cookie, csrf, 200)
	for i, test := range []struct {
		status int
		want   string
	}{{422, "catalog.json at the repository root"}, {422, "schemaVersion"}, {403, "authorization"}, {200, "stable"}} {
		mode.Store(int32(i))
		response := request(t, s, base+"/builds", "", cookie, csrf, test.status).Body.String()
		if !strings.Contains(response, test.want) || i < 3 && strings.Contains(response, "hidden") {
			t.Fatal("unexpected catalog diagnostic", i)
		}
	}
}
