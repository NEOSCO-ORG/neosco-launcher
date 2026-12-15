package hosting

import (
	"errors"
	"net"
	"net/http"
	"path"
	"strings"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

var ErrAPI = errors.New("choose an HTTP process in this environment with a matching API version, or confirm the API version of an external HTTPS endpoint")

// The index owns the API version. Only a new administrator approval may
// change the endpoint or accept a different contract for an external API.
func (h *Host) bindAPI(a *state.Application, apps []state.Application, req Approval, version string, global bool) error {
	c := &a.Desired
	if (!global || req.Rollback != 0) && c.APIVersion != version {
		return ErrAPI
	}
	prior := c.APIVersion
	c.APIVersion = version
	if c.Kind == "process" {
		return checkAPILinks(*a, apps)
	}
	edited := req.APIApp != "" || req.API != ""
	if edited {
		c.APIApp, c.API = req.APIApp, req.API
		if err := validatePublic(*c); err != nil {
			return err
		}
	}
	if c.APIApp == "" && strings.HasPrefix(c.API, "https://") {
		if version != "" && (edited || prior != version) && req.ExternalAPIVersion != version {
			return ErrAPI
		}
		if req.ExternalAPIVersion != "" && req.ExternalAPIVersion != version {
			return ErrAPI
		}
		return nil
	}
	if req.ExternalAPIVersion != "" {
		return ErrAPI
	}
	if c.APIApp == "" {
		if version == "" {
			return nil
		}
		// Accept an existing fully qualified local mount only on an exact match.
		// Persist its stable application key so renames never change the target.
		for _, other := range apps {
			if other.Environment != a.Environment || other.Desired.Kind != "process" {
				continue
			}
			prefix := "/" + h.Route(a.Environment, "").Alias + "/" + h.Route(a.Environment, other.Key).Alias
			if c.API == prefix || strings.HasPrefix(c.API, prefix+"/") {
				c.APIApp = other.Key
				c.API = strings.TrimPrefix(c.API, prefix)
				break
			}
		}
		if c.APIApp == "" {
			return ErrAPI
		}
	}
	if !alias.MatchString(c.APIApp) || !validAPIPath(c.API) {
		return ErrAPI
	}
	return checkAPILinks(*a, apps)
}

func validAPIPath(s string) bool {
	if s == "" || s == "/" {
		return true
	}
	return strings.HasPrefix(s, "/") && !strings.Contains(s, "%") &&
		path.Clean(s) == strings.TrimSuffix(s, "/")
}

func compatibleAPI(provider *state.Config, version string) bool {
	return provider != nil && provider.Kind == "process" && (provider.Probe == "" || provider.Probe == "http") && (version == "" || provider.APIVersion == version)
}

// Stop dependent sites explicitly before an incompatible change. A backend
// without linked sites has no prerequisite site or staging snapshot.
func checkAPILinks(a state.Application, apps []state.Application) error {
	c := a.Desired
	if c.Kind == "static" && c.APIApp == "" {
		return nil
	}
	for _, other := range apps {
		if other.Environment != a.Environment {
			continue
		}
		if c.Kind == "process" {
			if other.Active != nil && other.Active.APIApp == a.Key && !compatibleAPI(&c, other.Active.APIVersion) {
				return ErrAPI
			}
			continue
		}
		if other.Key != c.APIApp {
			continue
		}
		// An environment restart can restore sites before their provider.
		// A manually stopped provider has no scheduled resume.
		provider := other.Active
		if provider == nil {
			provider = other.Resume
		}
		if other.Stopping || !compatibleAPI(provider, c.APIVersion) {
			return ErrAPI
		}
		return nil
	}
	if c.APIApp != "" {
		return ErrAPI
	}
	return nil
}

// Called under routesMu.RLock. A dedicated site port or a site-only host
// cannot route a sibling at the same origin. Never guess an alternate origin.
func (h *Host) linkedEndpoint(a state.Application, r *http.Request, fixed string) (string, bool) {
	if fixed != "" {
		return "", false
	}
	target := a.Active.APIApp
	process := h.routes["/"+a.Environment+"/"+target+"/"]
	if process.Stopping || !compatibleAPI(process.Active, a.Active.APIVersion) {
		return "", false
	}
	domain := r.Host
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}
	route := h.mapping.domains[strings.ToLower(strings.TrimSuffix(domain, "."))]
	env := h.mapping.settings[a.Environment+"/"]
	app := h.mapping.settings[a.Environment+"/"+target]
	if app.Alias == "" || env.Alias == "" || route.App != "" {
		return "", false
	}
	prefix := ""
	if route.Environment == "" {
		if r.Host != h.Address || env.Canonical != "" && env.Canonical != "off" || app.Canonical != "" && app.Canonical != "off" {
			return "", false
		}
		prefix = "/" + env.Alias
	} else if route.Environment != a.Environment {
		return "", false
	}
	return prefix + "/" + app.Alias + a.Active.API, true
}
