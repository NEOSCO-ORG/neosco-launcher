package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

func TestPublishedContract(t *testing.T) {
	s, _ := newServer(t)
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://"+host+Base+"openapi.json", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	s.ServeHTTP(w, r)
	var spec struct {
		OpenAPI string
		Paths   map[string]map[string]json.RawMessage
	}
	if err = json.Unmarshal(w.Body.Bytes(), &spec); err != nil || spec.OpenAPI != "3.1.0" {
		t.Fatal("invalid contract", err)
	}
	for _, path := range []string{"/fleet/spokes/configure", "/fleet/spokes/remove", "/fleet/links/revoke"} {
		var op struct{ Responses map[string]json.RawMessage }
		if json.Unmarshal(spec.Paths[path]["post"], &op) != nil || op.Responses["204"] == nil || op.Responses["200"] != nil {
			t.Errorf("expected no-content response for %s", path)
		}
	}
	routes := map[string]bool{}
	for path, methods := range spec.Paths {
		for method := range methods {
			routes[strings.ToUpper(method)+" "+strings.TrimSuffix(api, "/")+path] = true
		}
	}
	for _, pattern := range s.operations {
		if !routes[pattern] {
			t.Errorf("undocumented route %s", pattern)
		}
		delete(routes, pattern)
	}
	for pattern := range routes {
		t.Errorf("unimplemented operation %s", pattern)
	}
}
