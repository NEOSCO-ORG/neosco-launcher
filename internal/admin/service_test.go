package admin

import (
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestHostServiceInfoAndStopAll(t *testing.T) {
	s, code := newServer(t)
	s.WithLocalToken("local-token")
	owner, csrf := signIn(t, s, "owner", rand.Text(), code)
	if _, err := s.db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	h, err := hosting.New(s.db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	s.WithHost(h)
	exe := "/opt/neosco-launcher"
	s.WithService("", exe, s.db.DataDir())
	siteDir := t.TempDir()
	if err = os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("site"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.db.ConfigureApp("owner", "lab", "site", state.Config{Kind: "static", Path: siteDir}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.ConfigureApp("owner", "lab", "worker", state.Config{Kind: "process", Path: exe, Health: "/"}, true); err != nil {
		t.Fatal(err)
	}
	if err = s.db.SetSupervision("owner", "lab", "worker", state.Supervision{Startup: "always", Failures: 3, Backoff: 10, Limit: 3}); err != nil {
		t.Fatal(err)
	}
	if err = h.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}
	var info struct {
		Mode             string         `json:"mode"`
		Manager          string         `json:"manager"`
		ServiceName      string         `json:"serviceName"`
		DesktopManaged   bool           `json:"desktopManaged"`
		Startup          map[string]int `json:"startup"`
		InstallCommand   string         `json:"installCommand"`
		ApplicationCount int            `json:"applicationCount"`
	}
	w := request(t, s, "service", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || info.Mode != "user" || info.Manager != "" || info.ServiceName != "neosco-launcher" || info.DesktopManaged || info.Startup["always"] != 1 || info.Startup["restore"] != 0 || info.ApplicationCount != 2 || !strings.Contains(info.InstallCommand, "service install --data-dir") {
		t.Fatal("user service info", w.Body.String(), err)
	}
	s.WithService("systemd", exe, s.db.DataDir())
	w = request(t, s, "service", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || info.Mode != "service" || info.Manager != "systemd" {
		t.Fatal("service mode info", w.Body.String(), err)
	}
	s.WithService("unknown", exe, s.db.DataDir())
	w = request(t, s, "service", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || info.Mode != "user" || info.Manager != "" {
		t.Fatal("invalid service manager shown as service", w.Body.String(), err)
	}
	s.WithService("", "/Applications/Neosco Launcher.app/Contents/MacOS/neosco-launcher", s.db.DataDir())
	w = request(t, s, "service", "", owner, csrf, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || !info.DesktopManaged {
		t.Fatal("desktop ownership not reported", w.Body.String(), err)
	}

	request(t, s, "stop-all", `{}`, owner, csrf, 400)
	request(t, s, "stop-all", `{"confirm":true}`, "", "", 401)
	w = request(t, s, "stop-all", `{"confirm":true}`, owner, csrf, 200)
	var summary hosting.StopAllSummary
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil || summary.Stopped != 1 || summary.Failed != 0 || len(summary.Results) != 1 || summary.Results[0].App != "site" {
		t.Fatal("stop-all response", w.Body.String(), err)
	}
	apps, err := s.db.Applications("lab")
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range apps {
		if app.Key == "site" && app.Active != nil {
			t.Fatal("started application was not stopped")
		}
	}
	audit := request(t, s, "audit", "", owner, csrf, 200).Body.String()
	if !strings.Contains(audit, `"action":"applications.stop-all"`) {
		t.Fatal("stop-all not audited", audit)
	}
	if err = h.Change("owner", "lab", "site", "start"); err != nil {
		t.Fatal(err)
	}

	local := func(body, token string, want int) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://"+host+api+"service/stop-all", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("X-Neosco-Local-Token", token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("local stop-all: status %d, want %d: %s", w.Code, want, w.Body.String())
		}
		return w
	}
	local(`{"confirm":true}`, "", 401)
	local(`{"confirm":false}`, "local-token", 400)
	w = local(`{"confirm":true}`, "local-token", 200)
	summary = hosting.StopAllSummary{}
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil || summary.Stopped != 1 || summary.Failed != 0 {
		t.Fatal("local stop-all", w.Body.String(), err)
	}
}
