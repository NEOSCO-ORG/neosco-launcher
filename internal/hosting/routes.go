package hosting

import (
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type routing struct {
	domains      map[string]state.Route
	environments map[string]string
	apps         map[string]string
	defaults     map[string]string
	fallback     string
	settings     map[string]state.Route
}

func (h *Host) RefreshRoutes() error {
	h.routingMu.Lock()
	defer h.routingMu.Unlock()
	rows, err := h.db.Routes()
	if err != nil {
		return err
	}
	next := routing{domains: map[string]state.Route{}, environments: map[string]string{}, apps: map[string]string{}, defaults: map[string]string{}, settings: map[string]state.Route{}}
	for _, r := range rows {
		next.settings[r.Environment+"/"+r.App] = r
		if r.Domain != "" {
			next.domains[r.Domain] = r
		}
		if r.App == "" {
			next.environments[r.Alias] = r.Environment
			if r.Default {
				next.fallback = r.Environment
			}
		} else {
			next.apps[r.Environment+"/"+r.Alias] = r.App
			if r.Default {
				next.defaults[r.Environment] = r.App
			}
		}
	}
	h.routesMu.Lock()
	h.mapping = next
	h.routesMu.Unlock()
	return nil
}

var dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var alias = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func (h *Host) UpdateRoute(actor string, r state.Route) error {
	if !h.mu.TryLock() {
		return ErrBusy
	}
	defer h.mu.Unlock()
	r.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), "."))
	if !alias.MatchString(r.Alias) || r.Alias == "neosco-launcher" || len(r.Domain) > 253 || net.ParseIP(r.Domain) != nil {
		return ErrConfiguration
	}
	if r.Domain != "" {
		for _, s := range strings.Split(r.Domain, ".") {
			if !dnsName.MatchString(s) {
				return ErrConfiguration
			}
		}
	}
	return h.replaceRoute(actor, r)
}

func (h *Host) Route(env, app string) state.Route {
	h.routesMu.RLock()
	defer h.routesMu.RUnlock()
	return h.mapping.settings[env+"/"+app]
}

type match struct {
	id, prefix, rest, environment string
	redirect                      bool
}

// Resolve host bindings first. Once an environment is selected, an unmatched
// path can only reach that environment's own default application.
func (h *Host) resolve(r *http.Request) match {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if h.TLS != nil && h.TLS.automatic != nil && (r.TLS == nil || !strings.EqualFold(host, r.TLS.ServerName) || !h.TLS.Allows(host)) {
		return match{}
	}
	domain := h.mapping.domains[strings.ToLower(strings.TrimSuffix(host, "."))]
	env, app := domain.Environment, domain.App
	if env == "" && r.Host != h.Address {
		return match{}
	}
	rest := strings.TrimPrefix(r.URL.Path, "/")
	prefix := "/"
	redirect := false
	if env == "" {
		first, tail, more := strings.Cut(rest, "/")
		env = h.mapping.environments[first]
		if env == "" {
			env = h.mapping.fallback
		} else {
			prefix += first + "/"
			rest = tail
			redirect = !more
		}
	}
	if env == "" {
		return match{}
	}
	if app == "" {
		first, tail, more := strings.Cut(rest, "/")
		app = h.mapping.apps[env+"/"+first]
		if app == "" {
			app = h.mapping.defaults[env]
		} else {
			prefix += first + "/"
			rest = tail
			redirect = !more
		}
	}
	if app == "" {
		return match{environment: env}
	}
	return match{id: "/" + env + "/" + app + "/", prefix: prefix, rest: rest, redirect: redirect}
}
