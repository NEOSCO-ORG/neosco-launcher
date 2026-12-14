package admin

import (
	_ "embed"
	"net/http"
)

//go:embed openapi.json
var contract []byte

func (s *Server) handleAPI(pattern string, handler http.HandlerFunc) {
	s.operations = append(s.operations, pattern)
	s.routes.HandleFunc(pattern, handler)
}
