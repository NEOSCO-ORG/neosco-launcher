package hosting

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestHTTPFixture(t *testing.T) {
	if os.Getenv("HOST") != "127.0.0.1" || os.Getenv("PORT") == "" || os.Args[len(os.Args)-1] != "fixture" {
		return
	}
	fmt.Println("fixture started")
	if os.Getenv("PORT") != "0" {
		if os.Getenv("APP_MODE") != "test=enabled" {
			t.Fatal("missing plain environment")
		}
		file := os.Getenv("APP_FILE")
		data, err := os.ReadFile(file)
		if err != nil || !filepath.IsAbs(file) || string(data) != "test content" {
			t.Fatal("wrong file delivery")
		}
		st, err := os.Stat(file)
		if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0600 {
			t.Fatal("incorrect file permissions")
		}
	}
	if os.Getenv("NEOSCO_DATA_DIR") != "" {
		t.Fatal("inherited private variable")
	}
	err := http.ListenAndServe("127.0.0.1:"+os.Getenv("PORT"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d %s %s", os.Getpid(), r.URL.RequestURI(), r.Header.Get("X-Forwarded-Prefix"))
	}))
	t.Fatal(err)
}

func TestProcessRestart(t *testing.T) {
	t.Setenv("NEOSCO_DATA_DIR", "private")
	dir := filepath.Join(t.TempDir(), "data")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			db.Close()
		}
	}()
	envKey := ""
	for i := 0; ; i++ {
		key := "reserve" + strconv.Itoa(i)
		if i == 0 {
			key = "lab"
		}
		env, err := db.CreateEnvironment("tester", key, key)
		if err != nil {
			t.Fatal(err)
		}
		l, e := net.Listen("tcp4", target(env.Port))
		if e == nil {
			l.Close()
			envKey = key
			break
		}
	}
	h, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestHTTPFixture$", "--", "fixture"}, Health: "/ready", Parallel: true}
	cfg.Variables = map[string]string{"PORT": "invalid"}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != state.ErrInvalid {
		t.Fatal("reserved variable", err)
	}
	cfg.Variables = map[string]string{"APP_MODE": "test=enabled", "APP_FILE": "overridden"}
	if err = h.Configure("tester", envKey, "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	deliver := true
	if err = h.SetSecret("tester", envKey, "api", "APP_FILE", "test content", false, &deliver); err != nil {
		t.Fatal(err)
	}
	change := func(action string) error { return h.Change("tester", envKey, "api", action) }
	if err = change("start"); err != nil {
		t.Fatal(err)
	}
	apps, err := db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p := apps[0].Process
	defer func() {
		if alive(p) {
			terminate(p)
		}
	}()
	check := func() {
		files, err := filepath.Glob(filepath.Join(h.fileSlot(p.Port), "run-*", "value-*"))
		if err != nil || len(files) != 1 {
			t.Fatal("missing active credential file")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/hello?x=1", nil))
		if w.Code != 200 || w.Body.String() != fmt.Sprintf("%d /hello?x=1 /%s/api", p.PID, envKey) {
			t.Fatalf("incorrect response %d %q", w.Code, w.Body.String())
		}
	}
	check()
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h, err = New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	check()
	if err = change("start"); !errors.Is(err, ErrAction) {
		t.Fatal("duplicate start")
	}
	forged := p
	forged.Started++
	if !errors.Is(terminate(forged), ErrIdentity) || !alive(p) {
		t.Fatal("identity check failed")
	}
	var logs string
	deadline := time.Now().Add(2 * time.Second)
	for {
		logs, err = h.Logs(envKey, "api")
		if err != nil || strings.Count(logs, "fixture started") == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || strings.Count(logs, "fixture started") != 1 {
		t.Fatalf("unexpected log %q (err=%v)", logs, err)
	}
	unsafe := cfg
	unsafe.Parallel = false
	if err = h.Configure("tester", envKey, "api", unsafe, false); err != nil {
		t.Fatal(err)
	}
	if err = change("reload"); err != ErrAction {
		t.Fatal("overlap without permission")
	}
	bad := cfg
	bad.Args = []string{"-test.run=^$"}
	if err = h.Configure("tester", envKey, "api", bad, false); err != nil {
		t.Fatal(err)
	}
	if err = change("reload"); err != ErrStart {
		t.Fatal("bad candidate accepted", err)
	}
	check()
	if err = h.Configure("tester", envKey, "api", cfg, false); err != nil {
		t.Fatal(err)
	}
	old := p
	done := make(chan error, 1)
	go func() { done <- change("reload") }()
switching:
	for {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
			break switching
		default:
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/ping", nil))
			if w.Code != 200 {
				t.Errorf("interrupted traffic %d", w.Code)
			}
		}
	}
	apps, err = db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p = apps[0].Process
	if _, err = os.Stat(h.fileSlot(old.Port)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retired credential remained")
	}
	if p.Port == old.Port || p.PID == old.PID || alive(old) {
		t.Fatal("incorrect replacement")
	}
	check()
	if pending, err := db.Pending(envKey, "api"); err != nil || pending.Port != 0 {
		t.Fatal("pending cleanup", err)
	}
	if err = change("reload"); err != nil {
		t.Fatal(err)
	}
	apps, err = db.Applications(envKey)
	if err != nil {
		t.Fatal(err)
	}
	p = apps[0].Process
	if p.Port != old.Port {
		t.Fatal("did not return to primary")
	}
	check()
	if err = change("stop"); err != nil || alive(p) {
		t.Fatal("process did not stop", err)
	}
	if _, err = os.Stat(h.fileSlot(p.Port)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("credential remained after stop")
	}
	if err = change("start"); err != nil {
		t.Fatal(err)
	}
	apps, err = db.Applications(envKey)
	if err != nil || len(apps) != 1 {
		t.Fatal("restart before deletion", apps, err)
	}
	p = apps[0].Process
	if err = h.DeleteApplication("tester", envKey, "api", false); !errors.Is(err, ErrConfirmation) {
		t.Fatal("deletion without confirmation", err)
	}
	if err = h.DeleteApplication("tester", envKey, "api", true); err != nil {
		t.Fatal(err)
	}
	if alive(p) {
		t.Fatal("deleted process remained alive")
	}
	if apps, err = db.Applications(envKey); err != nil || len(apps) != 0 {
		t.Fatal("application remained after deletion", apps, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "logs", envKey, "api.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("application log remained after deletion")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/"+envKey+"/api/", nil))
	if w.Code != 404 {
		t.Fatal("deleted route still served", w.Code)
	}
}

func TestInterruptedCandidateCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.CreateEnvironment("tester", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.Config{Kind: "process", Path: exe, Args: []string{"-test.run=^TestHTTPFixture$", "--", "fixture"}, Health: "/ready"}
	if err = db.ConfigureApp("tester", "lab", "api", cfg, true); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, cfg.Args...)
	cmd.Env = append(os.Environ(), "HOST=127.0.0.1", "PORT=0")
	detach(cmd)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go cmd.Wait()
	defer cmd.Process.Kill()
	p, err := identify(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	p.Port = 20017
	pending := state.Application{Environment: "lab", Key: "api", Process: p}
	if err = db.StageProcess("tester", pending, "starting"); err != nil {
		t.Fatal(err)
	}
	if err = db.StageProcess("tester", pending, "spawn"); err != nil {
		t.Fatal(err)
	}
	if _, err = New(db, "example.test"); err != nil {
		t.Fatal(err)
	}
	current, err := db.Pending("lab", "api")
	if err != nil || current.Port != 0 || alive(p) {
		t.Fatal("interrupted candidate survived")
	}
}

func TestProxyTransportIdlePoolConfig(t *testing.T) {
	if transport.MaxIdleConnsPerHost < 64 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want >= 64", transport.MaxIdleConnsPerHost)
	}
	if transport.MaxIdleConns < transport.MaxIdleConnsPerHost {
		t.Fatalf("MaxIdleConns = %d, want >= MaxIdleConnsPerHost (%d)", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
	}
	if transport.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v, want 30s", transport.ResponseHeaderTimeout)
	}
	if transport.IdleConnTimeout != 30*time.Second {
		t.Fatalf("IdleConnTimeout = %v, want 30s", transport.IdleConnTimeout)
	}
	if !transport.DisableCompression {
		t.Fatal("DisableCompression = false, want true")
	}
}

func TestProxyTransportIdleConnReuse(t *testing.T) {
	const (
		concurrency    = 16
		reqsPerWorker  = 25
		totalRequests  = concurrency * reqsPerWorker
		maxAllowedDial = concurrency * 2
	)

	var dials atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			dials.Add(1)
		}
	}
	srv.Start()
	defer func() {
		transport.CloseIdleConnections()
		srv.Close()
	}()

	client := &http.Client{Transport: transport}
	var wg sync.WaitGroup
	var firstErr atomic.Value
	wg.Add(concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			for range reqsPerWorker {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/ping", nil)
				if err != nil {
					firstErr.CompareAndSwap(nil, err)
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					firstErr.CompareAndSwap(nil, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					firstErr.CompareAndSwap(nil, fmt.Errorf("unexpected status %d", resp.StatusCode))
					return
				}
			}
		}()
	}
	wg.Wait()

	if err, ok := firstErr.Load().(error); ok && err != nil {
		t.Fatal(err)
	}
	gotDials := dials.Load()
	if gotDials == 0 || gotDials > maxAllowedDial {
		t.Fatalf("TCP dials = %d for %d requests at concurrency %d, want in [1, %d]", gotDials, totalRequests, concurrency, maxAllowedDial)
	}
}

func BenchmarkProxyIdlePool(b *testing.B) {
	for _, concurrency := range []int{8, 32, 64} {
		b.Run(fmt.Sprintf("concurrency=%d", concurrency), func(b *testing.B) {
			var dials atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok"))
			}))
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					dials.Add(1)
				}
			}
			srv.Start()
			defer func() {
				transport.CloseIdleConnections()
				srv.Close()
			}()

			client := &http.Client{Transport: transport}
			remaining := atomic.Int64{}
			remaining.Store(int64(b.N))
			var firstErr atomic.Value

			b.ResetTimer()
			var wg sync.WaitGroup
			wg.Add(concurrency)
			for range concurrency {
				go func() {
					defer wg.Done()
					for remaining.Add(-1) >= 0 {
						req, err := http.NewRequestWithContext(b.Context(), http.MethodGet, srv.URL+"/ping", nil)
						if err != nil {
							firstErr.CompareAndSwap(nil, err)
							return
						}
						resp, err := client.Do(req)
						if err != nil {
							firstErr.CompareAndSwap(nil, err)
							return
						}
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
						if resp.StatusCode != http.StatusOK {
							firstErr.CompareAndSwap(nil, fmt.Errorf("unexpected status %d", resp.StatusCode))
							return
						}
					}
				}()
			}
			wg.Wait()
			b.StopTimer()

			if err, ok := firstErr.Load().(error); ok && err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(dials.Load())*1000/float64(b.N), "dials/1k-req")
		})
	}
}

func TestProxyBufferPool(t *testing.T) {
	t.Run("sizing", func(t *testing.T) {
		pool := newProxyBufferPool()
		buf := pool.Get()
		if len(buf) != proxyCopyBufferSize {
			t.Fatalf("len(buf) = %d, want %d", len(buf), proxyCopyBufferSize)
		}
		if cap(buf) < proxyCopyBufferSize {
			t.Fatalf("cap(buf) = %d, want >= %d", cap(buf), proxyCopyBufferSize)
		}
		pool.Put(buf)

		var zero proxyBufferPool
		zbuf := zero.Get()
		if len(zbuf) != proxyCopyBufferSize || cap(zbuf) < proxyCopyBufferSize {
			t.Fatalf("zero pool returned len=%d cap=%d, want %d", len(zbuf), cap(zbuf), proxyCopyBufferSize)
		}
	})

	t.Run("reuse_and_reslice", func(t *testing.T) {
		pool := newProxyBufferPool()
		reusedHits := 0
		for range 64 {
			buf := pool.Get()
			orig := &buf[0]
			pool.Put(buf[:16])

			got := pool.Get()
			if len(got) != proxyCopyBufferSize {
				t.Fatalf("resliced len = %d, want %d", len(got), proxyCopyBufferSize)
			}
			if cap(got) < proxyCopyBufferSize {
				t.Fatalf("resliced cap = %d, want >= %d", cap(got), proxyCopyBufferSize)
			}
			if &got[0] == orig {
				reusedHits++
			}
			pool.Put(got)
		}
		if reusedHits == 0 {
			t.Fatal("expected at least one buffer reuse across 64 Put/Get cycles")
		}
	})

	t.Run("reject_undersized", func(t *testing.T) {
		pool := newProxyBufferPool()
		pool.Put(nil)
		pool.Put(make([]byte, 0, proxyCopyBufferSize-1))
		pool.Put(make([]byte, 1024))

		for range 8 {
			buf := pool.Get()
			if len(buf) != proxyCopyBufferSize || cap(buf) < proxyCopyBufferSize {
				t.Fatalf("got undersized buffer len=%d cap=%d, want %d", len(buf), cap(buf), proxyCopyBufferSize)
			}
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		pool := newProxyBufferPool()
		const workers = 16
		const iterations = 200

		var wg sync.WaitGroup
		wg.Add(workers)
		for id := range workers {
			go func(marker byte) {
				defer wg.Done()
				for range iterations {
					buf := pool.Get()
					if len(buf) != proxyCopyBufferSize {
						t.Errorf("len(buf) = %d, want %d", len(buf), proxyCopyBufferSize)
						return
					}
					buf[0] = marker
					buf[len(buf)-1] = marker
					if buf[0] != marker || buf[len(buf)-1] != marker {
						t.Errorf("buffer corrupted for worker %d", marker)
						return
					}
					pool.Put(buf)
				}
			}(byte(id + 1))
		}
		wg.Wait()
	})
}

type discardResponseWriter struct {
	header http.Header
	status int
}

func (w *discardResponseWriter) Header() http.Header {
	return w.header
}

func (w *discardResponseWriter) WriteHeader(code int) {
	w.status = code
}

func (w *discardResponseWriter) Write(p []byte) (int, error) {
	return len(p), nil
}

func newTestProxyHost(tb testing.TB, upstreamPort int) (*Host, state.Application) {
	tb.Helper()
	db, err := state.Open(filepath.Join(tb.TempDir(), "data"), "")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = db.Close() })

	h, err := New(db, "example.test")
	if err != nil {
		tb.Fatal(err)
	}

	proc := state.Process{
		PID:        os.Getpid(),
		Port:       upstreamPort,
		Started:    1,
		Executable: "test-proxy",
	}
	live := new(atomic.Bool)
	live.Store(true)
	h.liveness.trackSpawned(proc, live)

	app := state.Application{
		Environment: "lab",
		Key:         "api",
		Process:     proc,
	}
	return h, app
}

func TestHostProxyBufferPool(t *testing.T) {
	smallBody := bytes.Repeat([]byte("a"), 1024)
	largeBody := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	tinyBody := []byte("short")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Prefix", r.Header.Get("X-Forwarded-Prefix"))
		w.Header().Set("RateLimit-Limit", "999")
		w.Header().Set("RateLimit-Remaining", "998")
		w.Header().Set("RateLimit-Reset", "60")
		switch r.URL.Path {
		case "/small":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(smallBody)
		case "/large":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(largeBody)
		case "/tiny":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tinyBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer func() {
		transport.CloseIdleConnections()
		srv.Close()
	}()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	h, app := newTestProxyHost(t, port)
	noopModify := func(*http.Response) error { return nil }

	t.Run("headers_and_body_integrity", func(t *testing.T) {
		rec := httptest.NewRecorder()
		rec.Header().Set("RateLimit-Limit", "10")
		rec.Header().Set("RateLimit-Remaining", "9")
		rec.Header().Set("RateLimit-Reset", "30")

		req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/small", nil)
		h.proxy(rec, req, app, "/lab/api/", "small", noopModify)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if !bytes.Equal(rec.Body.Bytes(), smallBody) {
			t.Fatalf("small body mismatch: got %d bytes, want %d", rec.Body.Len(), len(smallBody))
		}
		if got := rec.Header().Get("X-Seen-Prefix"); got != "/lab/api" {
			t.Fatalf("X-Forwarded-Prefix = %q, want %q", got, "/lab/api")
		}
		if got := rec.Header().Get("RateLimit-Limit"); got != "10" {
			t.Fatalf("RateLimit-Limit = %q, want %q", got, "10")
		}
		if got := rec.Header().Get("RateLimit-Remaining"); got != "9" {
			t.Fatalf("RateLimit-Remaining = %q, want %q", got, "9")
		}
		if got := rec.Header().Get("RateLimit-Reset"); got != "30" {
			t.Fatalf("RateLimit-Reset = %q, want %q", got, "30")
		}

		largeRec := httptest.NewRecorder()
		largeReq := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/large", nil)
		h.proxy(largeRec, largeReq, app, "/lab/api/", "large", noopModify)
		if largeRec.Code != http.StatusOK || !bytes.Equal(largeRec.Body.Bytes(), largeBody) {
			t.Fatalf("large response mismatch: status=%d len=%d", largeRec.Code, largeRec.Body.Len())
		}

		tinyRec := httptest.NewRecorder()
		tinyReq := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/tiny", nil)
		h.proxy(tinyRec, tinyReq, app, "/lab/api/", "tiny", noopModify)
		if tinyRec.Code != http.StatusOK || !bytes.Equal(tinyRec.Body.Bytes(), tinyBody) {
			t.Fatalf("tiny response after large mismatch: status=%d body=%q", tinyRec.Code, tinyRec.Body.String())
		}
	})

	t.Run("reduced_allocations", func(t *testing.T) {
		upstream := &url.URL{Scheme: "http", Host: target(port)}
		runUnpooled := func() {
			w := &discardResponseWriter{header: make(http.Header)}
			req := httptest.NewRequest(http.MethodGet, "http://example.test/small", nil)
			rp := &httputil.ReverseProxy{
				Transport: transport,
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.Out.URL.Path = "/small"
					pr.Out.URL.RawPath = ""
					pr.SetURL(upstream)
					pr.SetXForwarded()
					pr.Out.Header.Set("X-Forwarded-Prefix", "/lab/api")
				},
			}
			rp.ServeHTTP(w, req)
			if w.status != http.StatusOK {
				t.Fatalf("unexpected status %d", w.status)
			}
		}
		runPooled := func() {
			w := &discardResponseWriter{header: make(http.Header)}
			req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/small", nil)
			h.proxy(w, req, app, "/lab/api/", "small", noopModify)
			if w.status != http.StatusOK {
				t.Fatalf("unexpected status %d", w.status)
			}
		}

		// Warm up keep-alive connections and buffer pool before measuring.
		runUnpooled()
		runPooled()

		unpooled := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				runUnpooled()
			}
		})
		pooled := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				runPooled()
			}
		})

		// Under -race, Go's sync.Pool randomly drops 25% of Put items, reducing
		// the expected 32 KiB/op savings to ~24 KiB/op. Require >= 16 KiB/op.
		saved := unpooled.AllocedBytesPerOp() - pooled.AllocedBytesPerOp()
		if saved < 16*1024 {
			t.Fatalf("expected >= 16 KiB/op saved by proxyBuffers, got unpooled=%d B/op pooled=%d B/op (saved=%d B/op)",
				unpooled.AllocedBytesPerOp(), pooled.AllocedBytesPerOp(), saved)
		}
	})
}

func BenchmarkProxyBufferPool(b *testing.B) {
	sizes := []struct {
		name string
		size int
	}{
		{name: "1KiB", size: 1024},
		{name: "64KiB", size: 64 * 1024},
	}

	for _, tc := range sizes {
		b.Run(tc.name, func(b *testing.B) {
			payload := bytes.Repeat([]byte("x"), tc.size)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
			}))
			defer func() {
				transport.CloseIdleConnections()
				srv.Close()
			}()

			port := srv.Listener.Addr().(*net.TCPAddr).Port
			h, app := newTestProxyHost(b, port)
			noopModify := func(*http.Response) error { return nil }

			// Warm up the connection pool and buffer pool before timing.
			warmW := &discardResponseWriter{header: make(http.Header)}
			warmReq := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/payload", nil)
			h.proxy(warmW, warmReq, app, "/lab/api/", "payload", noopModify)
			if warmW.status != http.StatusOK {
				b.Fatalf("warmup status = %d, want 200", warmW.status)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				w := &discardResponseWriter{header: make(http.Header)}
				req := httptest.NewRequest(http.MethodGet, "http://example.test/lab/api/payload", nil)
				h.proxy(w, req, app, "/lab/api/", "payload", noopModify)
				if w.status != http.StatusOK {
					b.Fatalf("status = %d, want 200", w.status)
				}
			}
		})
	}
}
