package traffic

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func allowedRequest(e *Engine, w http.ResponseWriter, r *http.Request, env, app, rest string) bool {
	a := e.Admit(w, r, env, app, rest)
	if a == nil {
		return false
	}
	a.Close()
	return true
}
func TestBrowserPolicy(t *testing.T) {
	e := &Engine{cache: map[string]*policy{}, layers: map[string]string{"lab/one": `{"inFlight":1,"headerBytes":512,"manageCors":true,"browserHeaders":true,"origins":["https://ui.example.test"],"methods":["GET","PUT"]}`}}
	for _, tc := range []struct {
		origin, verb, headers string
		want                  int
	}{
		{"https://ui.example.test", "PUT", "Authorization, Content-Type", 204},
		{"https://other.example.test", "PUT", "Accept", 403},
		{"https://ui.example.test", "POST", "Accept", 405},
		{"https://ui.example.test", "PUT", "X-Unsupported", 403},
	} {
		r := httptest.NewRequest("OPTIONS", "/", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Access-Control-Request-Method", tc.verb)
		r.Header.Set("Access-Control-Request-Headers", tc.headers)
		w := httptest.NewRecorder()
		if allowedRequest(e, w, r, "lab", "one", "") || w.Code != tc.want {
			t.Fatal(tc, w.Code)
		}
		if tc.want == 204 && w.Header().Get("Access-Control-Allow-Origin") != tc.origin {
			t.Fatal("missing CORS origin")
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Origin", "https://ui.example.test")
	a := e.Admit(w, r, "lab", "one", "")
	if a == nil || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("headers")
	}
	upstream := &http.Response{Header: http.Header{"Access-Control-Allow-Origin": {"*"}, "Set-Cookie": {"example"}, "X-Frame-Options": {"DENY"}}}
	if err := a.ModifyResponse(upstream); err != nil || len(upstream.Header) != 1 || upstream.Header.Get("Set-Cookie") != "example" {
		t.Fatal("upstream header handling")
	}
	other := httptest.NewRecorder()
	if allowedRequest(e, other, r, "lab", "one", "") || other.Code != 503 || !allowedRequest(e, httptest.NewRecorder(), r, "lab", "two", "") {
		t.Fatal("concurrency")
	}
	a.Close()
	if !allowedRequest(e, httptest.NewRecorder(), r, "lab", "one", "") {
		t.Fatal("failed to release")
	}
	r.Header.Set("X-Long", strings.Repeat("z", 512))
	other = httptest.NewRecorder()
	if allowedRequest(e, other, r, "lab", "one", "") || other.Code != 431 {
		t.Fatal("header size")
	}
	for _, raw := range []string{`{"origins":["*"]}`, `{"origins":["https://ui.example.test/path"]}`, `{"origins":["http://a@ui.example.test"]}`, `{"inFlight":-1}`, `{"readSeconds":0}`} {
		if _, _, err := merge(defaults(), "*", raw); err != ErrPolicy {
			t.Fatal(raw)
		}
	}
}
