package traffic

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

type Pages struct {
	db    *state.Store
	edit  sync.Mutex
	mu    sync.RWMutex
	saved map[state.PageKey]state.Page
}

type PageInput struct {
	Action      string      `json:"action"`
	Environment string      `json:"environment"`
	App         string      `json:"app"`
	Status      int         `json:"status"`
	Revision    string      `json:"revision"`
	Settings    *state.Page `json:"settings"`
}
type PageView struct {
	Saved     state.Page `json:"saved"`
	Builtin   string     `json:"builtin"`
	Effective string     `json:"effective"`
	Source    string     `json:"source"`
	Preview   string     `json:"preview"`
	Revision  string     `json:"revision"`
}

const builtin = "<h1>{{status}} · {{title}}</h1>\n<p>{{message}}</p>"

var messages = map[int]string{
	403: "Access to this resource is restricted.",
	404: "The requested page could not be found.",
	429: "Too many requests. Please wait before trying again.",
	502: "The application did not return a valid response.",
	503: "Please try again shortly.",
	504: "The application took too long to respond.",
}
var ErrPage = errors.New("check the status, tags, placeholders and application scope")
var ErrPageRevision = errors.New("the error page changed, reload it before saving")

// Parse a small fragment language. Only fixed literal tags can enter markup.
// Placeholder values have no access to the request, configuration or upstream.
func render(text string, status int, maintenance bool) (string, error) {
	if len(text) > 8192 || strings.TrimSpace(text) == "" {
		return "", ErrPage
	}
	title := http.StatusText(status)
	if maintenance {
		title = "Maintenance in progress"
	}
	message := messages[status]
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>` + html.EscapeString(title) + "</title><main>")
	var stack []string
	for len(text) > 0 {
		i := strings.IndexAny(text, "<{}")
		if i < 0 {
			b.WriteString(html.EscapeString(text))
			break
		}
		b.WriteString(html.EscapeString(text[:i]))
		text = text[i:]
		end := ">"
		if text[0] != '<' {
			end = "}}"
		}
		token, tail, ok := strings.Cut(text, end)
		if !ok {
			return "", ErrPage
		}
		token += end
		switch token {
		case "{{status}}":
			b.WriteString(strconv.Itoa(status))
		case "{{title}}":
			b.WriteString(html.EscapeString(title))
		case "{{message}}":
			b.WriteString(html.EscapeString(message))
		case "<br>":
			b.WriteString(token)
		case "<h1>", "<h2>", "<strong>", "<em>", "<p>":
			if len(stack) >= 12 {
				return "", ErrPage
			}
			stack = append(stack, "</"+token[1:])
			b.WriteString(token)
		default:
			if len(stack) == 0 || stack[len(stack)-1] != token {
				return "", ErrPage
			}
			stack = stack[:len(stack)-1]
			b.WriteString(token)
		}
		text = tail
	}
	if len(stack) != 0 {
		return "", ErrPage
	}
	b.WriteString("</main></html>")
	return b.String(), nil
}

func (p *Pages) load(db *state.Store) error {
	saved, err := db.Pages()
	if err != nil {
		return err
	}
	for k, v := range saved {
		if _, err := render(v.Template, k.Status, false); v.Template != "" && err != nil {
			delete(saved, k)
		}
	}
	p.mu.Lock()
	p.db, p.saved = db, saved
	p.mu.Unlock()
	return nil
}

func (p *Pages) layers(env, app string, status int) [3]state.Page {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out [3]state.Page
	out[0] = p.saved[state.PageKey{Scope: "*", Status: status}]
	if env != "" {
		out[1] = p.saved[state.PageKey{Scope: env, Status: status}]
	}
	if env != "" && app != "" {
		out[2] = p.saved[state.PageKey{Scope: scope(env, app), Status: status}]
	}
	return out
}
func resolved(layers [3]state.Page) (string, string) {
	for i := 2; i >= 0; i-- {
		if t := layers[i].Template; t != "" {
			return t, [3]string{"Global", "Environment", "Application"}[i]
		}
	}
	return builtin, "Built-in"
}

func revision(layers [3]state.Page) string {
	data, _ := json.Marshal(layers)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (p *Pages) Edit(actor string, in PageInput) (PageView, error) {
	var view PageView
	if messages[in.Status] == "" || in.App != "" && in.Environment == "" {
		return view, ErrPage
	}
	p.edit.Lock()
	defer p.edit.Unlock()
	index := 0
	if in.Environment != "" {
		routes, err := p.db.Routes()
		if err != nil {
			return view, err
		}
		for _, r := range routes {
			if r.Environment == in.Environment && r.App == in.App {
				index = 1
				if in.App != "" {
					index = 2
				}
				break
			}
		}
		if index == 0 {
			return view, state.ErrMissing
		}
	}
	layers := p.layers(in.Environment, in.App, in.Status)
	view = PageView{Saved: layers[index], Builtin: builtin, Revision: revision(layers)}
	if in.Action != "inspect" {
		if (in.Action != "save" && in.Action != "preview") || in.Settings == nil || in.Settings.Intercept && index != 2 {
			return view, ErrPage
		}
		if view.Revision != in.Revision {
			return view, ErrPageRevision
		}
		layers[index] = *in.Settings
	}
	view.Effective, view.Source = resolved(layers)
	var err error
	view.Preview, err = render(view.Effective, in.Status, false)
	if err != nil {
		return PageView{}, err
	}
	if in.Action == "save" {
		k := state.PageKey{Scope: scope(in.Environment, in.App), Status: in.Status}
		if err = p.db.SavePage(actor, k, *in.Settings); err != nil {
			return PageView{}, err
		}
		p.mu.Lock()
		p.saved[k] = *in.Settings
		p.mu.Unlock()
		view.Saved = *in.Settings
		view.Revision = revision(layers)
	}
	return view, nil
}

// Honor explicit API preferences including vendor +json and +xml media types.
func representation(accept string) string {
	best, quality := "html", -1.0
	for _, part := range strings.Split(accept, ",") {
		typ, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		q := 1.0
		if raw, ok := params["q"]; ok {
			q, err = strconv.ParseFloat(raw, 64)
			if err != nil || !(q > 0 && q <= 1) {
				continue
			}
		}
		if q <= quality {
			continue
		}
		switch {
		case typ == "application/json" || strings.HasSuffix(typ, "+json"):
			best = "json"
		case typ == "application/xml" || typ == "text/xml" || strings.HasSuffix(typ, "+xml"):
			best = "xml"
		case typ == "text/html" || typ == "application/xhtml+xml":
			best = "html"
		default:
			continue
		}
		quality = q
	}
	return best
}

func htmlHeaders(h http.Header) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept")
}

func (p *Pages) Write(w http.ResponseWriter, r *http.Request, env, app string, status int, maintenance bool) {
	h := w.Header()
	if maintenance {
		h.Set("Retry-After", "60")
		h.Set("X-Neosco-Maintenance", "true")
	}
	h.Set("Cache-Control", "no-store")
	body := ""
	switch representation(r.Header.Get("Accept")) {
	case "json":
		h.Add("Vary", "Accept")
		h.Set("Content-Type", "application/json")
		body = fmt.Sprintf(`{"status":%d,"error":%q}`, status, http.StatusText(status))
		if maintenance {
			body = `{"maintenance":true}`
		}
	case "xml":
		h.Add("Vary", "Accept")
		h.Set("Content-Type", "application/xml")
		body = fmt.Sprintf("<error><status>%d</status><title>%s</title></error>", status, html.EscapeString(http.StatusText(status)))
		if maintenance {
			body = "<maintenance>true</maintenance>"
		}
	default:
		htmlHeaders(h)
		text, _ := resolved(p.layers(env, app, status))
		body, _ = render(text, status, maintenance)
	}
	w.WriteHeader(status)
	if r.Method != "HEAD" {
		io.WriteString(w, body)
	}
}

// Never inspect an upstream body. A replacement has independent headers and
// length, even when the original was compressed, streamed or had trailers.
func (p *Pages) Intercept(r *http.Request, res *http.Response, env, app string) {
	if messages[res.StatusCode] == "" || app == "" {
		return
	}
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || typ != "text/html" || representation(r.Header.Get("Accept")) != "html" {
		return
	}
	layers := p.layers(env, app, res.StatusCode)
	if !layers[2].Intercept {
		return
	}
	text, _ := resolved(layers)
	body, err := render(text, res.StatusCode, false)
	if err != nil {
		return
	}
	res.Body.Close()
	retry := res.Header.Get("Retry-After")
	res.Header = make(http.Header)
	htmlHeaders(res.Header)
	if retry != "" {
		res.Header.Set("Retry-After", retry)
	}
	res.Trailer = nil
	res.TransferEncoding = nil
	res.ContentLength = int64(len(body))
	res.Header.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == "HEAD" {
		body = ""
	}
	res.Body = io.NopCloser(strings.NewReader(body))
}
