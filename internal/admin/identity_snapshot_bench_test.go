package admin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/hosting"
)

type discardResponseWriter struct {
	header http.Header
	code   int
}

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header)}
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) WriteHeader(statusCode int)  { w.code = statusCode }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardResponseWriter) Flush()                      {}

func newCountingBenchServer(b *testing.B) (*Server, string) {
	b.Helper()
	db, _ := openCountingStore(b)
	code := rand.Text()
	s, err := New(db, host, "test", code, func() {}, fstest.MapFS{"index.html": {Data: []byte("test")}})
	if err != nil {
		b.Fatal(err)
	}
	h, err := hosting.New(db, "example.test")
	if err != nil {
		b.Fatal(err)
	}
	s.WithHost(h)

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
	return s, cookie
}

func startSSEStreams(ctx context.Context, s *Server, cookie string, count int) *sync.WaitGroup {
	var wg sync.WaitGroup
	for i := range count {
		path := api + "events"
		if i%2 == 1 {
			path = api + "traffic/events"
		}
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://"+host+endpoint, nil).WithContext(ctx)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", cookie)
			s.ServeHTTP(newDiscardResponseWriter(), req)
		}(path)
	}
	return &wg
}

func startKeepaliveWorkers(ctx context.Context, s *Server, cookie string, count int) *sync.WaitGroup {
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "http://"+host+api+"events", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", cookie)
			for ctx.Err() == nil {
				_ = s.current(req)
			}
		}()
	}
	return &wg
}

func BenchmarkIdentitySnapshot(b *testing.B) {
	b.Run("session_under_50_sse_streams", func(b *testing.B) {
		s, cookie := newCountingBenchServer(b)
		ctx, cancel := context.WithCancel(context.Background())
		wg := startSSEStreams(ctx, s, cookie, 50)
		// Allow all 50 SSE streams to complete initial handshake.
		time.Sleep(50 * time.Millisecond)

		latencies := make([]time.Duration, 0, b.N)
		queryCounter.Store(0)
		b.ResetTimer()
		for range b.N {
			req := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", cookie)
			w := httptest.NewRecorder()
			start := time.Now()
			s.ServeHTTP(w, req)
			elapsed := time.Since(start)
			if w.Code != http.StatusOK {
				b.Fatalf("session status %d: %s", w.Code, w.Body.String())
			}
			latencies = append(latencies, elapsed)
		}
		b.StopTimer()
		queries := queryCounter.Load()
		cancel()
		wg.Wait()

		slices.Sort(latencies)
		b.ReportMetric(float64(percentile(latencies, 0.50))/float64(time.Millisecond), "p50-ms")
		b.ReportMetric(float64(percentile(latencies, 0.95))/float64(time.Millisecond), "p95-ms")
		b.ReportMetric(float64(queries)/float64(b.N), "queries/op")
	})

	b.Run("session_under_50_concurrent_keepalives", func(b *testing.B) {
		s, cookie := newCountingBenchServer(b)
		ctx, cancel := context.WithCancel(context.Background())
		wg := startKeepaliveWorkers(ctx, s, cookie, 50)
		time.Sleep(20 * time.Millisecond)

		latencies := make([]time.Duration, 0, b.N)
		queryCounter.Store(0)
		b.ResetTimer()
		for range b.N {
			req := httptest.NewRequest("GET", "http://"+host+api+"session", nil)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Cookie", cookie)
			w := httptest.NewRecorder()
			start := time.Now()
			s.ServeHTTP(w, req)
			elapsed := time.Since(start)
			if w.Code != http.StatusOK {
				b.Fatalf("session status %d: %s", w.Code, w.Body.String())
			}
			latencies = append(latencies, elapsed)
		}
		b.StopTimer()
		queries := queryCounter.Load()
		cancel()
		wg.Wait()

		slices.Sort(latencies)
		b.ReportMetric(float64(percentile(latencies, 0.50))/float64(time.Millisecond), "p50-ms")
		b.ReportMetric(float64(percentile(latencies, 0.95))/float64(time.Millisecond), "p95-ms")
		b.ReportMetric(float64(queries)/float64(b.N), "queries/op")
	})
}
