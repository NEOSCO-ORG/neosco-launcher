package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestPageMarkup(t *testing.T) {
	for _, bad := range []string{"<script>alert(1)</script>", "<p style='color:red'>text</p>", "<img src=x>", "<em>unclosed", "<p></h2>", "{{request}}", "{{.}}", "{{title", "<", " ", strings.Repeat("<br>", 2049)} {
		if _, err := render(bad, 403, false); err == nil {
			t.Errorf("accepted %.32q", bad)
		}
	}
	out, err := render("<h2>{{status}} {{title}}</h2><p>A & B<br><strong>{{message}}</strong></p>", 404, false)
	if err != nil || !strings.Contains(out, "404 Not Found") || !strings.Contains(out, "A &amp; B") {
		t.Fatal(out, err)
	}
}

func TestScopedPages(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: t.TempDir()}, true); err != nil {
		t.Fatal(err)
	}
	engine, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	pages := &engine.Pages
	input := PageInput{Action: "inspect", Environment: "lab", App: "site", Status: 403}
	before, err := pages.Edit("owner", input)
	if err != nil || before.Source != "Built-in" {
		t.Fatal(before, err)
	}
	save := func(env, app, template string) {
		t.Helper()
		req := PageInput{Action: "inspect", Environment: env, App: app, Status: 403}
		view, err := pages.Edit("owner", req)
		if err != nil {
			t.Fatal(err)
		}
		req.Revision = view.Revision
		req.Settings = &state.Page{Template: template}
		req.Action = "preview"
		preview, err := pages.Edit("owner", req)
		if err != nil || preview.Saved != view.Saved || !strings.Contains(preview.Preview, template) {
			t.Fatal(preview, err)
		}
		req.Action = "save"
		if _, err = pages.Edit("owner", req); err != nil {
			t.Fatal(err)
		}
	}
	check := func(env, app, text string) {
		t.Helper()
		w := httptest.NewRecorder()
		pages.Write(w, httptest.NewRequest("GET", "/secret", nil), env, app, 403, false)
		if w.Code != 403 || !strings.Contains(w.Body.String(), text) || strings.Contains(w.Body.String(), "secret") || w.Header().Get("Content-Security-Policy") == "" {
			t.Fatal(w.Body.String())
		}
	}
	save("", "", "global page")
	input.Action = "save"
	input.Settings = &state.Page{Template: "stale"}
	input.Revision = before.Revision
	if _, err = pages.Edit("owner", input); err != ErrPageRevision {
		t.Fatal(err)
	}
	save("lab", "", "environment page")
	save("lab", "site", "application page")
	engine, err = New(db)
	if err != nil {
		t.Fatal(err)
	}
	pages = &engine.Pages
	check("lab", "site", "application page")
	check("lab", "other", "environment page")
	check("other", "site", "global page")
	save("lab", "site", "")
	check("lab", "site", "environment page")
	save("lab", "", "")
	check("lab", "site", "global page")
	save("", "", "")
	check("lab", "site", "Forbidden")
}

func TestPageNegotiation(t *testing.T) {
	p := Pages{saved: map[state.PageKey]state.Page{{Scope: "*", Status: 503}: {Template: "Custom {{title}}"}}}
	for _, tc := range []struct {
		method, accept string
		maintenance    bool
		want           string
	}{
		{"GET", "text/html", true, "Custom Maintenance in progress"},
		{"GET", "application/json", true, `{"maintenance":true}`},
		{"GET", "application/xml", true, "<maintenance>true</maintenance>"},
		{"GET", "application/problem+json", false, `{"status":503,"error":"Service Unavailable"}`},
		{"GET", "application/xml;q=1, application/json;q=.5", false, "<error><status>503</status>"},
		{"GET", "application/json;q=0,text/html", false, "Custom Service Unavailable"},
		{"HEAD", "application/json", true, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, "/", nil)
		r.Header.Set("Accept", tc.accept)
		p.Write(w, r, "lab", "site", 503, tc.maintenance)
		if w.Code != 503 || !strings.Contains(w.Body.String(), tc.want) || tc.method == "HEAD" && w.Body.Len() > 0 || tc.maintenance != (w.Header().Get("Retry-After") == "60") {
			t.Fatal(tc, w.Body.String())
		}
	}
}

func TestInterceptOnlySelectedApplicationStatusAndHTML(t *testing.T) {
	p := Pages{saved: map[state.PageKey]state.Page{
		{Scope: "lab", Status: 502}:     {Template: "Sorry"},
		{Scope: "lab/one", Status: 502}: {Intercept: true},
	}}
	for _, tc := range []struct {
		app, kind, accept string
		status            int
		replace           bool
	}{
		{"one", "text/html; charset=utf-8", "text/html", 502, true},
		{"two", "text/html", "text/html", 502, false},
		{"one", "application/json", "text/html", 502, false},
		{"one", "application/xml", "text/html", 502, false},
		{"one", "text/html", "application/json", 502, false},
		{"one", "text/html", "text/html", 503, false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept", tc.accept)
		res := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.kind}, "Content-Encoding": {"gzip"}, "X-Private": {"detail"}, "Retry-After": {"30"}}, Trailer: http.Header{"X-Private": {"detail"}}, Body: io.NopCloser(strings.NewReader("private"))}
		p.Intercept(r, res, "lab", tc.app)
		body, _ := io.ReadAll(res.Body)
		if tc.replace {
			if !strings.Contains(string(body), "Sorry") || strings.Contains(string(body), "private") || res.ContentLength != int64(len(body)) || res.Header.Get("Content-Encoding") != "" || res.Header.Get("X-Private") != "" || res.Header.Get("Retry-After") != "30" || res.Trailer != nil {
				t.Fatal(res, string(body))
			}
		} else if string(body) != "private" || res.Header.Get("X-Private") != "detail" {
			t.Fatal(tc)
		}
	}
}
