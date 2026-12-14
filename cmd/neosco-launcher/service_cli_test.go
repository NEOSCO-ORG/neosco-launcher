package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/service"
)

func runtimeFixture(t *testing.T, handler http.HandlerFunc) (string, func()) {
	t.Helper()
	server := httptest.NewServer(handler)
	dir := t.TempDir()
	rt := discovery{URL: server.URL + "/neosco-launcher/", LocalToken: "local-secret"}
	data, err := json.Marshal(rt)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "runtime.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return dir, server.Close
}

func TestStopAllCLI(t *testing.T) {
	var called bool
	dir, closeServer := runtimeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != "POST" || r.URL.Path != "/neosco-launcher/api/v1/service/stop-all" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("X-Neosco-Local-Token") != "local-secret" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("headers %v", r.Header)
		}
		body := new(bytes.Buffer)
		if _, err := body.ReadFrom(r.Body); err != nil || body.String() != `{"confirm":true}` {
			t.Errorf("body %q %v", body.String(), err)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(stopAllResponse{Stopped: 2, Results: []stopAllResult{{App: "one", Status: "stopped"}, {App: "two", Status: "stopped"}}})
	})
	defer closeServer()
	var out bytes.Buffer
	if err := run(t.Context(), []string{"stop-all", "--data-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if !called || strings.TrimSpace(out.String()) != "Stopped 2 applications." {
		t.Fatal("stop-all output", out.String(), called)
	}

	dir2, close2 := runtimeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		json.NewEncoder(w).Encode(map[string]string{"message": "synthetic refusal"})
	})
	defer close2()
	if err := run(t.Context(), []string{"stop-all", "--data-dir", dir2}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "synthetic refusal") {
		t.Fatal("stop-all failure", err)
	}
	dir3, close3 := runtimeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(stopAllResponse{Stopped: 1, Failed: 1, Results: []stopAllResult{
			{Environment: "lab", App: "good", Status: "stopped"},
			{Environment: "lab", App: "bad", Status: "stop failed"},
		}})
	})
	defer close3()
	if err := run(t.Context(), []string{"stop-all", "--data-dir", dir3}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "lab/bad") {
		t.Fatal("partial stop-all failure", err)
	}
	if err := run(t.Context(), []string{"stop-all", "--data-dir", filepath.Join(t.TempDir(), "missing")}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing runtime accepted")
	}
}

func TestServiceCLI(t *testing.T) {
	oldInstall, oldUninstall, oldQuery := serviceInstall, serviceUninstall, serviceQuery
	oldStart, oldStop, oldRestart := serviceStart, serviceStop, serviceRestart
	t.Cleanup(func() {
		serviceInstall, serviceUninstall, serviceQuery = oldInstall, oldUninstall, oldQuery
		serviceStart, serviceStop, serviceRestart = oldStart, oldStop, oldRestart
	})
	dir := t.TempDir()
	var installed service.Options
	serviceInstall = func(o service.Options) (service.Status, error) {
		installed = o
		return service.Status{Manager: "systemd", Name: service.Name, Installed: true, Running: true, Path: "/etc/systemd/system/neosco-launcher.service", Detail: "enabled and started"}, nil
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"service", "install", "--data-dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(installed.Executable) || installed.DataDir != dir || !strings.Contains(out.String(), "Installed neosco-launcher as a systemd service") || !strings.Contains(out.String(), "enabled and started") {
		t.Fatal("service install", installed, out.String())
	}
	serviceQuery = func() (service.Status, error) {
		return service.Status{Manager: "systemd", Name: service.Name, Installed: true, Running: true, Path: "/etc/systemd/system/neosco-launcher.service", Detail: "active"}, nil
	}
	out.Reset()
	if err := run(t.Context(), []string{"service", "status"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "installed, running · active") {
		t.Fatal("service status", out.String())
	}
	serviceQuery = func() (service.Status, error) {
		return service.Status{Manager: "systemd", Name: service.Name, Installed: false}, nil
	}
	out.Reset()
	if err := run(t.Context(), []string{"service", "status"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not installed") {
		t.Fatal("missing service status", out.String())
	}
	serviceUninstall = func() error { return nil }
	out.Reset()
	if err := run(t.Context(), []string{"service", "uninstall"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "data was preserved") {
		t.Fatal("uninstall output", out.String())
	}
	var actions []string
	serviceStart = func() error { actions = append(actions, "start"); return nil }
	serviceStop = func() error { actions = append(actions, "stop"); return nil }
	serviceRestart = func() error { actions = append(actions, "restart"); return nil }
	for _, sub := range []string{"start", "stop", "restart"} {
		out.Reset()
		if err := run(t.Context(), []string{"service", sub}, &out); err != nil {
			t.Fatal(sub, err)
		}
		if !strings.Contains(out.String(), "neosco-launcher service "+map[string]string{"start": "started", "stop": "stopped", "restart": "restarted"}[sub]) {
			t.Fatal("service action output", sub, out.String())
		}
	}
	if got := strings.Join(actions, ","); got != "start,stop,restart" {
		t.Fatal("service actions", got)
	}
	// stop --stop-all calls the local stop-all endpoint before stopping the service.
	actions = nil
	dir2, close2 := runtimeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		actions = append(actions, "stop-all")
		json.NewEncoder(w).Encode(stopAllResponse{Stopped: 1, Results: []stopAllResult{{App: "one", Status: "stopped"}}})
	})
	defer close2()
	out.Reset()
	if err := run(t.Context(), []string{"service", "stop", "--stop-all", "--data-dir", dir2}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(actions, ","); got != "stop-all,stop" {
		t.Fatal("stop-all ordering", got)
	}
	if !strings.Contains(out.String(), "Stopped 1 applications.") || !strings.Contains(out.String(), "neosco-launcher service stopped.") {
		t.Fatal("stop-all output", out.String())
	}
	if err := run(t.Context(), []string{"service", "unknown"}, &bytes.Buffer{}); err == nil {
		t.Fatal("unknown service command accepted")
	}
}
