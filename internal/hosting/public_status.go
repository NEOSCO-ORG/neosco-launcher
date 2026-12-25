package hosting

import (
	"bytes"
	"context"
	"html/template"
	"net/http"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type publicApplicationView struct {
	Key    string
	Status string
	Label  string
}
type publicEnvironmentView struct {
	Name   string
	Status string
	Label  string
	Apps   []publicApplicationView
}
type publicStatusPage struct {
	Title        string
	Environments []publicEnvironmentView
}

var publicStatusTemplate = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root { color-scheme: light; font-family: system-ui, -apple-system, Segoe UI, sans-serif; }
body { margin: 0; background: #f4f7fc; color: #18253d; }
main { max-width: 720px; margin: 0 auto; padding: 48px 20px; }
h1 { margin: 0 0 28px; font-size: 2rem; }
section { background: #fff; border: 1px solid #dce4f0; border-radius: 12px; padding: 20px 24px; margin: 0 0 18px; }
h2 { margin: 0 0 8px; font-size: 1.2rem; }
.summary { display: flex; align-items: center; gap: 8px; margin: 0 0 14px; color: #4a5a74; }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
li { display: grid; grid-template-columns: auto 1fr auto; align-items: center; gap: 12px; }
strong { font-size: 0.9rem; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; background: #67758c; }
.dot.operational { background: #1f8a4c; }
.dot.maintenance { background: #3568c9; }
.dot.degraded { background: #b36b00; }
.dot.unavailable { background: #b42336; }
</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
{{if .Environments}}
{{range .Environments}}
<section>
<h2>{{.Name}}</h2>
<p class="summary"><span class="dot {{.Status}}" aria-hidden="true"></span>{{.Label}}</p>
<ul>
{{range .Apps}}
<li><span class="dot {{.Status}}" aria-hidden="true"></span><span>{{.Key}}</span><strong>{{.Label}}</strong></li>
{{end}}
</ul>
</section>
{{end}}
{{else}}
<p>No public services are currently listed.</p>
{{end}}
</main>
</body>
</html>
`))

var publicStatusRank = map[string]int{"operational": 0, "maintenance": 1, "degraded": 2, "unavailable": 3}

func publicStatusLabel(status string) string {
	switch status {
	case "operational":
		return "Operational"
	case "maintenance":
		return "Maintenance"
	case "degraded":
		return "Degraded"
	default:
		return "Unavailable"
	}
}

func (h *Host) publicApplicationState(a state.Application, healthy bool) string {
	scheduled, _ := h.Scheduled(a.Environment, a.Key)
	if a.Maintenance || scheduled {
		return "maintenance"
	}
	if h.Paused(a.Environment) || a.Stopping || a.Active == nil {
		return "unavailable"
	}
	if healthy {
		return "operational"
	}
	return "degraded"
}

func (h *Host) publicStatusView(ctx context.Context, view state.StatusView) (publicStatusPage, error) {
	apps, err := h.db.Applications("")
	if err != nil {
		return publicStatusPage{}, err
	}
	byKey := map[string]state.Application{}
	for _, a := range apps {
		byKey[a.Environment+"/"+a.Key] = a
	}

	type visibleApp struct {
		app      state.Application
		label    string
		resolved string
	}
	type visibleEnv struct {
		name string
		apps []visibleApp
	}

	var envs []visibleEnv
	var candidates []state.Application
	for _, env := range view.Environments {
		if !env.Visible {
			continue
		}
		var list []visibleApp
		for _, app := range env.Apps {
			if !app.Visible {
				continue
			}
			a, ok := byKey[env.Key+"/"+app.Key]
			if !ok {
				continue
			}
			label := app.Label
			if label == "" {
				label = app.Key
			}
			scheduled, _ := h.Scheduled(a.Environment, a.Key)
			var resolved string
			switch {
			case a.Maintenance || scheduled:
				resolved = "maintenance"
			case h.Paused(a.Environment) || a.Stopping || a.Active == nil:
				resolved = "unavailable"
			default:
				candidates = append(candidates, a)
			}
			list = append(list, visibleApp{app: a, label: label, resolved: resolved})
		}
		if len(list) > 0 {
			envs = append(envs, visibleEnv{name: env.Name, apps: list})
		}
	}

	health := h.HealthyBatch(ctx, candidates)

	page := publicStatusPage{Title: view.Title}
	for _, env := range envs {
		item := publicEnvironmentView{Name: env.name, Status: "operational"}
		for _, entry := range env.apps {
			status := entry.resolved
			if status == "" {
				if health[entry.app.Prefix()] {
					status = "operational"
				} else {
					status = "degraded"
				}
			}
			item.Apps = append(item.Apps, publicApplicationView{Key: entry.label, Status: status, Label: publicStatusLabel(status)})
			if publicStatusRank[status] > publicStatusRank[item.Status] {
				item.Status = status
			}
		}
		item.Label = publicStatusLabel(item.Status)
		page.Environments = append(page.Environments, item)
	}
	return page, nil
}

// servePublicStatus handles the launcher-owned public probes and the optional
// status page. It returns false for other reserved paths and a disabled page.
func (h *Host) servePublicStatus(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	switch path {
	case "/neosco-launcher/livez", "/neosco-launcher/readyz", "/neosco-launcher/status", "/neosco-launcher/status/":
	default:
		return false
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	switch path {
	case "/neosco-launcher/livez":
		w.WriteHeader(http.StatusNoContent)
		return true
	case "/neosco-launcher/readyz":
		w.Header().Set("Content-Type", "application/json")
		if _, err := h.db.Port(); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method == "GET" {
				w.Write([]byte("{\"status\":\"unavailable\"}\n"))
			}
			return true
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == "GET" {
			w.Write([]byte("{\"status\":\"ready\"}\n"))
		}
		return true
	}
	view, err := h.db.Status()
	if err != nil || !view.Enabled {
		return false
	}
	page, err := h.publicStatusView(r.Context(), view)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method == "GET" {
			w.Write([]byte("<!doctype html><title>Status unavailable</title><p>Status is temporarily unavailable.</p>"))
		}
		return true
	}
	var body bytes.Buffer
	if err = publicStatusTemplate.Execute(&body, page); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	if r.Method == "GET" {
		w.Write(body.Bytes())
	}
	return true
}
