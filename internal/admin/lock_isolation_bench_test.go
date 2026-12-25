package admin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/fleet"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func newBenchServer(b *testing.B) (*Server, string, string, string) {
	b.Helper()
	db, err := state.Open(filepath.Join(b.TempDir(), "data"), "")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	code := rand.Text()
	s, err := New(db, host, "test", code, func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		b.Fatal(err)
	}
	password := rand.Text()
	setupBody := fmt.Sprintf(`{"username":"owner","password":%q,"setupCode":%q}`, password, code)
	r := httptest.NewRequest("POST", "http://"+host+api+"setup", strings.NewReader(setupBody))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		b.Fatalf("setup failed: %d %s", w.Code, w.Body.String())
	}
	c := w.Result().Cookies()[0]
	cookie := c.Name + "=" + c.Value

	sessReq := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
	sessReq.RemoteAddr = "127.0.0.1:12345"
	sessReq.Header.Set("Cookie", cookie)
	sessW := httptest.NewRecorder()
	s.ServeHTTP(sessW, sessReq)
	var info struct{ CSRF string }
	if err := json.Unmarshal(sessW.Body.Bytes(), &info); err != nil || info.CSRF == "" {
		b.Fatalf("session lookup failed: %d %s", sessW.Code, sessW.Body.String())
	}
	return s, password, cookie, info.CSRF
}

func startLoginLoad(ctx context.Context, s *Server, password string, workers int) *sync.WaitGroup {
	loginBody := fmt.Sprintf(`{"username":"owner","password":%q}`, password)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				req := httptest.NewRequest("POST", "http://"+host+api+"login", strings.NewReader(loginBody)).WithContext(ctx)
				req.RemoteAddr = "127.0.0.1:12345"
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", "http://"+host)
				w := httptest.NewRecorder()
				s.ServeHTTP(w, req)
			}
		}()
	}
	return &wg
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func BenchmarkConcurrentLoginLoad(b *testing.B) {
	b.Run("overview", func(b *testing.B) {
		s, password, cookie, _ := newBenchServer(b)
		ctx, cancel := context.WithCancel(context.Background())
		wg := startLoginLoad(ctx, s, password, 2)
		// Allow background login goroutines to enter Argon2id hashing.
		time.Sleep(20 * time.Millisecond)

		latencies := make([]time.Duration, 0, b.N)
		b.ResetTimer()
		for range b.N {
			req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", cookie)
			w := httptest.NewRecorder()
			start := time.Now()
			s.ServeHTTP(w, req)
			elapsed := time.Since(start)
			if w.Code != http.StatusOK {
				b.Fatalf("overview status %d: %s", w.Code, w.Body.String())
			}
			latencies = append(latencies, elapsed)
		}
		b.StopTimer()
		cancel()
		wg.Wait()

		slices.Sort(latencies)
		b.ReportMetric(float64(percentile(latencies, 0.50))/float64(time.Millisecond), "p50-ms")
		b.ReportMetric(float64(percentile(latencies, 0.95))/float64(time.Millisecond), "p95-ms")
	})

	b.Run("relay", func(b *testing.B) {
		s, password, cookie, csrf := newBenchServer(b)
		linkReq := httptest.NewRequest("POST", "http://"+host+api+"fleet/links", strings.NewReader(`{"name":"bench-hub","role":"admin","ipAllow":["127.0.0.1/32"]}`))
		linkReq.RemoteAddr = "127.0.0.1:12345"
		linkReq.Header.Set("Content-Type", "application/json")
		linkReq.Header.Set("Origin", "http://"+host)
		linkReq.Header.Set("Cookie", cookie)
		linkReq.Header.Set("X-CSRF-Token", csrf)
		linkW := httptest.NewRecorder()
		s.ServeHTTP(linkW, linkReq)
		if linkW.Code != http.StatusCreated {
			b.Fatalf("create link failed: %d %s", linkW.Code, linkW.Body.String())
		}
		var created struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(linkW.Body.Bytes(), &created); err != nil || created.Token == "" {
			b.Fatalf("decode link failed: %v", err)
		}

		relayHandler := s.RelayHandler()
		ctx, cancel := context.WithCancel(context.Background())
		wg := startLoginLoad(ctx, s, password, 2)
		time.Sleep(20 * time.Millisecond)

		latencies := make([]time.Duration, 0, b.N)
		b.ResetTimer()
		for range b.N {
			req := httptest.NewRequest("GET", "http://"+host+api+"overview", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set(fleet.HeaderKey, created.Token)
			req.Header.Set(fleet.HeaderActor, "bench")
			req.Header.Set(fleet.HeaderDepth, "1")
			w := httptest.NewRecorder()
			start := time.Now()
			relayHandler.ServeHTTP(w, req)
			elapsed := time.Since(start)
			if w.Code != http.StatusOK {
				b.Fatalf("relay status %d: %s", w.Code, w.Body.String())
			}
			latencies = append(latencies, elapsed)
		}
		b.StopTimer()
		cancel()
		wg.Wait()

		slices.Sort(latencies)
		b.ReportMetric(float64(percentile(latencies, 0.50))/float64(time.Millisecond), "p50-ms")
		b.ReportMetric(float64(percentile(latencies, 0.95))/float64(time.Millisecond), "p95-ms")
	})
}
