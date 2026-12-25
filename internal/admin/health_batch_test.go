package admin

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
	"github.com/shirou/gopsutil/v4/process"
)

func selfProcessForPort(tb testing.TB, port int) state.Process {
	tb.Helper()
	pid := os.Getpid()
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		tb.Fatal(err)
	}
	started, err := p.CreateTime()
	if err != nil || started <= 0 {
		tb.Fatalf("CreateTime: %v (%d)", err, started)
	}
	exe, err := p.Exe()
	if err != nil || exe == "" {
		tb.Fatalf("Exe: %v (%q)", err, exe)
	}
	return state.Process{PID: pid, Started: started, Executable: exe, Port: port}
}

func setupAdminWithHungApps(tb testing.TB, count int) *Server {
	tb.Helper()
	db, err := state.Open(filepath.Join(tb.TempDir(), "data"), "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { db.Close() })
	if _, err := db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		tb.Fatal(err)
	}
	s, err := New(db, host, "test", rand.Text(), func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		tb.Fatal(err)
	}

	stop := make(chan struct{})
	servers := make([]*httptest.Server, count)
	tb.Cleanup(func() {
		close(stop)
		for _, srv := range servers {
			if srv != nil {
				srv.Close()
			}
		}
	})

	for i := range count {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		}))
		servers[i] = srv
		key := fmt.Sprintf("hung-%d", i+1)
		p := selfProcessForPort(tb, srv.Listener.Addr().(*net.TCPAddr).Port)
		cfg := state.Config{Kind: "process", Path: p.Executable, Probe: "http", Health: "/health"}
		if err := db.ConfigureApp("owner", "lab", key, cfg, true); err != nil {
			tb.Fatal(err)
		}
		a := state.Application{Environment: "lab", Key: key, Desired: cfg, Active: &cfg, Process: p}
		if err := db.Transition("owner", a, "start"); err != nil {
			tb.Fatal(err)
		}
	}

	h, err := hosting.New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}
	s.WithHost(h)
	return s
}

func TestParallelHealthProbesAdmin(t *testing.T) {
	s := setupAdminWithHungApps(t, 6)

	t.Run("nodeStatusData", func(t *testing.T) {
		start := time.Now()
		status, err := s.nodeStatusData(t.Context())
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if status.Health != "degraded" || status.Unhealthy != 6 || status.Running != 0 {
			t.Fatalf("unexpected node status: %+v", status)
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("nodeStatusData probed sequentially: took %v for 6 hung apps", elapsed)
		}
		t.Logf("nodeStatusData with 6 hung apps took %v", elapsed)
	})

	t.Run("applications", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://127.0.0.1/neosco-launcher/api/v1/environments/lab/apps", nil)
		req.SetPathValue("key", "lab")
		w := httptest.NewRecorder()

		start := time.Now()
		s.applications(w, req, session{user: "owner", identity: state.Identity{Global: true}})
		elapsed := time.Since(start)
		if w.Code != 200 {
			t.Fatalf("applications returned %d: %s", w.Code, w.Body.String())
		}
		var body struct {
			Apps []struct {
				Key     string `json:"key"`
				Healthy bool   `json:"healthy"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if len(body.Apps) != 6 {
			t.Fatalf("expected 6 apps, got %d", len(body.Apps))
		}
		for _, a := range body.Apps {
			if a.Healthy {
				t.Fatalf("expected %s to be unhealthy", a.Key)
			}
		}
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("applications probed sequentially: took %v for 6 hung apps", elapsed)
		}
		t.Logf("applications with 6 hung apps took %v", elapsed)
	})

	t.Run("checkIncidents", func(t *testing.T) {
		start := time.Now()
		s.checkIncidents(t.Context(), time.Now())
		elapsed := time.Since(start)
		if elapsed >= 1500*time.Millisecond {
			t.Fatalf("checkIncidents probed sequentially: took %v for 6 hung apps", elapsed)
		}
		t.Logf("checkIncidents with 6 hung apps took %v", elapsed)
	})
}

func BenchmarkNodeStatusDataHung(b *testing.B) {
	s := setupAdminWithHungApps(b, 6)
	b.ResetTimer()
	for b.Loop() {
		if _, err := s.nodeStatusData(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkApplicationsHung(b *testing.B) {
	s := setupAdminWithHungApps(b, 6)
	v := session{user: "owner", identity: state.Identity{Global: true}}
	b.ResetTimer()
	for b.Loop() {
		req := httptest.NewRequest("GET", "http://127.0.0.1/neosco-launcher/api/v1/environments/lab/apps", nil)
		req.SetPathValue("key", "lab")
		w := httptest.NewRecorder()
		s.applications(w, req, v)
		if w.Code != 200 {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func BenchmarkCheckIncidentsHung(b *testing.B) {
	s := setupAdminWithHungApps(b, 6)
	b.ResetTimer()
	for b.Loop() {
		s.checkIncidents(b.Context(), time.Now())
	}
}
