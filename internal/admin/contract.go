package admin

import (
	_ "embed"
	"net/http"
	"strings"
)

//go:embed openapi.json
var contract []byte

func deferredMutation(pattern string) bool {
	switch pattern {
	case "POST " + api + "traffic",
		"POST " + api + "error-pages",
		"POST " + api + "login-link",
		"POST " + api + "logout",
		"POST " + api + "rum",
		"POST " + api + "update-shutdown":
		return true
	}
	return strings.Contains(pattern, api+"fleet/proxy/")
}

func (s *Server) handleAPI(pattern string, handler http.HandlerFunc) {
	s.operations = append(s.operations, pattern)
	if strings.HasPrefix(pattern, "POST ") && !deferredMutation(pattern) {
		handler = s.publishOnSuccess(handler)
	}
	s.routes.HandleFunc(pattern, handler)
}
