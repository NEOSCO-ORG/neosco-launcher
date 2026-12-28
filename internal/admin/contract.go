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
		"POST " + api + "traffic/rollback",
		"POST " + api + "traffic/simulate",
		"POST " + api + "traffic/acknowledgments",
		"POST " + api + "error-pages",
		"POST " + api + "login-link",
		"POST " + api + "logout",
		"POST " + api + "rum",
		"POST " + api + "update-shutdown":
		return true
	}
	return strings.Contains(pattern, api+"fleet/proxy/")
}

func eventScopes(pattern string) []string {
	route, ok := strings.CutPrefix(pattern, "POST "+api)
	if !ok {
		return nil
	}
	switch route {
	case "setup":
		return []string{"session", "overview", "users"}
	case "login":
		return []string{"session", "audit"}
	case "totp/{action}":
		return []string{"session", "users", "audit"}
	case "environments":
		return []string{"overview", "audit"}
	case "environments/import":
		return []string{"overview", "apps", "databases", "sources", "shared", "audit"}
	case "environments/{key}/rename":
		return []string{"overview", "audit"}
	case "environments/{key}/delete":
		return []string{"overview", "apps", "databases", "sources", "shared", "traffic", "error-pages", "audit"}
	case "environments/{key}/block",
		"environments/{key}/route",
		"environments/{key}/deploy",
		"environments/{key}/lifecycle",
		"environments/{key}/maintenance":
		return []string{"apps", "overview", "audit"}
	case "environments/{key}/sources":
		return []string{"sources", "audit"}
	case "environments/{key}/apps",
		"environments/{key}/apps/{app}/runtime",
		"environments/{key}/apps/{app}/delete",
		"environments/{key}/apps/{app}/label":
		return []string{"apps", "overview", "audit"}
	case "environments/{key}/apps/{app}/retention",
		"environments/{key}/apps/{app}/logging",
		"environments/{key}/apps/{app}/supervision",
		"environments/{key}/apps/{app}/secrets":
		return []string{"apps", "audit"}
	case "environments/{key}/apps/{app}/shared-secrets":
		return []string{"shared", "apps", "audit"}
	case "environments/{key}/apps/{app}/{action}":
		return []string{"apps", "overview", "logs", "audit"}
	case "environments/{key}/databases":
		return []string{"databases", "overview", "audit"}
	case "environments/{key}/databases/{database}/schedule":
		return []string{"schedule", "databases", "audit"}
	case "environments/{key}/databases/{database}/delete":
		return []string{"databases", "backups", "schedule", "overview", "audit"}
	case "environments/{key}/databases/{database}/{operation}":
		return []string{"databases", "backups", "audit"}
	case "shared-secrets":
		return []string{"shared", "audit"}
	case "users":
		return []string{"users", "session", "audit"}
	case "audit/retention":
		return []string{"audit", "audit-retention"}
	case "status":
		return []string{"status", "audit"}
	case "logging":
		return []string{"logging", "audit"}
	case "access/allowlist",
		"access/allowlist/reset",
		"access/allowlist/recovery":
		return []string{"admin-access", "audit"}
	case "updates/configure",
		"updates/apply":
		return []string{"updates", "audit"}
	case "updates/check":
		return []string{"updates"}
	case "stop-all",
		"service/stop-all":
		return []string{"overview", "apps", "host-service", "audit"}
	case "telemetry":
		return []string{"telemetry", "rum", "audit"}
	case "metrics":
		return []string{"metrics", "audit"}
	case "diagnostics":
		return []string{"audit"}
	case "runtimes":
		return []string{"runtimes", "audit"}
	case "traffic/bans":
		return []string{"bans", "analytics", "audit"}
	case "traffic/countries",
		"traffic/bots",
		"traffic/waf-bundle":
		return []string{"traffic", "audit"}
	case "fleet/spokes/configure",
		"fleet/spokes/remove":
		return []string{"fleet-spokes", "fleet-overview", "audit"}
	case "fleet/spokes/test":
		return []string{"fleet-spokes", "fleet-overview"}
	case "fleet/links",
		"fleet/links/rotate",
		"fleet/links/revoke":
		return []string{"fleet-links", "audit"}
	case "fleet/updates/check":
		return []string{"fleet-overview"}
	case "fleet/updates/apply":
		return []string{"fleet-overview", "updates", "audit"}
	case "telegram":
		return []string{"telegram", "alerts", "audit"}
	case "alerts":
		return []string{"alerts", "audit"}
	case "incidents":
		return []string{"incidents", "audit"}
	default:
		return nil
	}
}

func (s *Server) handleAPI(pattern string, handler http.HandlerFunc) {
	s.operations = append(s.operations, pattern)
	if strings.HasPrefix(pattern, "POST ") && !deferredMutation(pattern) {
		handler = s.publishOnSuccess(eventScopes(pattern), handler)
	}
	s.routes.HandleFunc(pattern, handler)
}
