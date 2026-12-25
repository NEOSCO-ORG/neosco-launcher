package releases

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClonesDefaultTransport(t *testing.T) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Skip("http.DefaultTransport is not *http.Transport")
	}
	beforeIdle := defaultTransport.MaxIdleConnsPerHost

	client, err := New("https://example.invalid", "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.http.Transport)
	}
	if got == defaultTransport {
		t.Fatal("expected cloned transport, got http.DefaultTransport pointer")
	}
	if got.MaxIdleConnsPerHost < maxConcurrency {
		t.Fatalf("MaxIdleConnsPerHost = %d, want >= %d", got.MaxIdleConnsPerHost, maxConcurrency)
	}
	if defaultTransport.MaxIdleConnsPerHost != beforeIdle {
		t.Fatal("http.DefaultTransport was mutated")
	}
}

func TestRepositoriesPaginationAndValidation(t *testing.T) {
	t.Run("multi-page ordering and concurrency", func(t *testing.T) {
		const totalPages = 5
		token := rand.Text()
		var inFlight, peak atomic.Int64
		barrier := make(chan struct{})
		var barrierOnce sync.Once

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page > 1 {
				cur := inFlight.Add(1)
				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= 2 {
					barrierOnce.Do(func() { close(barrier) })
				}
				select {
				case <-barrier:
				case <-time.After(2 * time.Second):
					t.Errorf("page %d did not observe concurrent page fetch", page)
				case <-r.Context().Done():
					inFlight.Add(-1)
					return
				}
				// Delay earlier pages slightly longer to verify ordering does not depend on completion order.
				time.Sleep(time.Duration(totalPages-page) * 5 * time.Millisecond)
				inFlight.Add(-1)
			}
			json.NewEncoder(w).Encode(map[string]any{
				"items":      []map[string]string{{"key": fmt.Sprintf("repo-p%d-a", page)}, {"key": fmt.Sprintf("repo-p%d-b", page)}},
				"pagination": map[string]int{"page": page, "total_pages": totalPages},
			})
		}))
		defer srv.Close()

		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := client.repositories(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"repo-p1-a", "repo-p1-b",
			"repo-p2-a", "repo-p2-b",
			"repo-p3-a", "repo-p3-b",
			"repo-p4-a", "repo-p4-b",
			"repo-p5-a", "repo-p5-b",
		}
		if !slices.Equal(keys, want) {
			t.Fatalf("keys = %v, want %v", keys, want)
		}
		if peak.Load() < 2 {
			t.Fatalf("expected concurrent page fetches, peak = %d", peak.Load())
		}
	})

	t.Run("zero total_pages", func(t *testing.T) {
		token := rand.Text()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"items":[],"pagination":{"page":1,"total_pages":0}}`)
		}))
		defer srv.Close()
		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		keys, err := client.repositories(t.Context())
		if err != nil || len(keys) != 0 {
			t.Fatalf("got %v, %v; want empty slice, nil", keys, err)
		}
	})

	t.Run("over 100 pages rejected on page 1", func(t *testing.T) {
		token := rand.Text()
		var reqs atomic.Int64
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs.Add(1)
			fmt.Fprint(w, `{"items":[{"key":"repo-1"}],"pagination":{"page":1,"total_pages":101}}`)
		}))
		defer srv.Close()
		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.repositories(t.Context()); err != ErrMetadata {
			t.Fatalf("err = %v, want ErrMetadata", err)
		}
		if reqs.Load() != 1 {
			t.Fatalf("requests = %d, want 1", reqs.Load())
		}
	})

	t.Run("duplicate key across pages", func(t *testing.T) {
		token := rand.Text()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			json.NewEncoder(w).Encode(map[string]any{
				"items":      []map[string]string{{"key": "dup-repo"}},
				"pagination": map[string]int{"page": page, "total_pages": 2},
			})
		}))
		defer srv.Close()
		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.repositories(t.Context()); err != ErrMetadata {
			t.Fatalf("err = %v, want ErrMetadata", err)
		}
	})
}

func TestDiscoverConcurrencyOrderAndErrorPrecedence(t *testing.T) {
	t.Run("concurrent catalogs, single pagination pass, deterministic order", func(t *testing.T) {
		const totalRepos = 24
		token := rand.Text()
		var page1Reqs, page2Reqs atomic.Int64
		var inFlight, peak atomic.Int64
		barrier := make(chan struct{})
		var barrierOnce sync.Once

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/api/v1/repositories" {
				page, _ := strconv.Atoi(r.URL.Query().Get("page"))
				switch page {
				case 1:
					page1Reqs.Add(1)
					items := make([]map[string]string, 0, 12)
					for i := 0; i < 12; i++ {
						items = append(items, map[string]string{"key": fmt.Sprintf("repo-%02d", i)})
					}
					json.NewEncoder(w).Encode(map[string]any{
						"items":      items,
						"pagination": map[string]int{"page": 1, "total_pages": 2},
					})
				case 2:
					page2Reqs.Add(1)
					items := make([]map[string]string, 0, 12)
					for i := 12; i < totalRepos; i++ {
						items = append(items, map[string]string{"key": fmt.Sprintf("repo-%02d", i)})
					}
					json.NewEncoder(w).Encode(map[string]any{
						"items":      items,
						"pagination": map[string]int{"page": 2, "total_pages": 2},
					})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
				return
			}
			if strings.HasSuffix(r.URL.Path, "/download/catalog.json") {
				cur := inFlight.Add(1)
				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= 2 {
					barrierOnce.Do(func() { close(barrier) })
				}
				select {
				case <-barrier:
				case <-time.After(2 * time.Second):
					t.Error("catalog fetches did not run concurrently")
				case <-r.Context().Done():
					inFlight.Add(-1)
					return
				}
				// Reverse delay so later repos finish before earlier repos.
				repo := strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/")
				repo = strings.TrimSuffix(repo, "/download/catalog.json")
				if strings.HasPrefix(repo, "repo-0") {
					time.Sleep(15 * time.Millisecond)
				}
				inFlight.Add(-1)
				fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		catalogs, err := client.Discover(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(catalogs) != totalRepos {
			t.Fatalf("got %d catalogs, want %d", len(catalogs), totalRepos)
		}
		for i, c := range catalogs {
			want := fmt.Sprintf("repo-%02d", i)
			if c.Repo != want {
				t.Fatalf("catalog[%d].Repo = %q, want %q", i, c.Repo, want)
			}
		}
		if page1Reqs.Load() != 1 || page2Reqs.Load() != 1 {
			t.Fatalf("pagination requests page1=%d page2=%d, want 1 each", page1Reqs.Load(), page2Reqs.Load())
		}
		if peak.Load() < 2 || peak.Load() > maxConcurrency {
			t.Fatalf("peak concurrency = %d, want in [2, %d]", peak.Load(), maxConcurrency)
		}
	})

	t.Run("soft error precedence", func(t *testing.T) {
		cases := []struct {
			name      string
			responses map[string]int
			want      error
		}{
			{
				name:      "invalid beats missing and access",
				responses: map[string]int{"r1": 403, "r2": 404, "r3": 200}, // r3 returns invalid JSON
				want:      ErrCatalogInvalid,
			},
			{
				name:      "missing beats access",
				responses: map[string]int{"r1": 403, "r2": 404},
				want:      ErrCatalogMissing,
			},
			{
				name:      "access only",
				responses: map[string]int{"r1": 403, "r2": 403},
				want:      ErrAccess,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				token := rand.Text()
				items := make([]map[string]string, 0, len(tc.responses))
				for k := range tc.responses {
					items = append(items, map[string]string{"key": k})
				}
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/api/v1/repositories" {
						json.NewEncoder(w).Encode(map[string]any{
							"items":      items,
							"pagination": map[string]int{"page": 1, "total_pages": 1},
						})
						return
					}
					repo := strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/")
					repo = strings.TrimSuffix(repo, "/download/catalog.json")
					code := tc.responses[repo]
					if code == 200 {
						fmt.Fprint(w, `{"schemaVersion":99,"channels":[]}`)
						return
					}
					w.WriteHeader(code)
				}))
				defer srv.Close()
				client, err := New(srv.URL, token, srv.Client().Transport)
				if err != nil {
					t.Fatal(err)
				}
				catalogs, err := client.Discover(t.Context())
				if err != tc.want || len(catalogs) != 0 {
					t.Fatalf("got (%v, %v), want ([], %v)", catalogs, err, tc.want)
				}
			})
		}
	})

	t.Run("hard error cancels in-flight requests", func(t *testing.T) {
		token := rand.Text()
		var canceled atomic.Int64
		started := make(chan struct{})
		var startedOnce sync.Once

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/repositories" {
				fmt.Fprint(w, `{"items":[{"key":"slow"},{"key":"fail"}],"pagination":{"page":1,"total_pages":1}}`)
				return
			}
			if strings.Contains(r.URL.Path, "/slow/") {
				startedOnce.Do(func() { close(started) })
				<-r.Context().Done()
				canceled.Add(1)
				return
			}
			if strings.Contains(r.URL.Path, "/fail/") {
				select {
				case <-started:
				case <-time.After(time.Second):
				}
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		client, err := New(srv.URL, token, srv.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		if _, err := client.Discover(ctx); err != ErrAuth {
			t.Fatalf("err = %v, want ErrAuth", err)
		}
		deadline := time.Now().Add(time.Second)
		for canceled.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if canceled.Load() == 0 {
			t.Fatal("expected slow in-flight catalog request to be canceled")
		}
	})
}

func TestReadManyBatchAndErrors(t *testing.T) {
	token := rand.Text()
	var page1Reqs, page2Reqs atomic.Int64
	var inFlight, peak atomic.Int64
	barrier := make(chan struct{})
	var barrierOnce sync.Once

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/repositories" {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			switch page {
			case 1:
				page1Reqs.Add(1)
				fmt.Fprint(w, `{"items":[{"key":"r1"},{"key":"r2"},{"key":"r3"}],"pagination":{"page":1,"total_pages":2}}`)
			case 2:
				page2Reqs.Add(1)
				fmt.Fprint(w, `{"items":[{"key":"r4"},{"key":"r5"},{"key":"nochan"}],"pagination":{"page":2,"total_pages":2}}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if strings.HasSuffix(r.URL.Path, "/download/catalog.json") {
			if strings.Contains(r.URL.Path, "/nochan/") {
				fmt.Fprint(w, `{"schemaVersion":1,"channels":["beta"]}`)
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := peak.Load()
				if cur <= prev || peak.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				barrierOnce.Do(func() { close(barrier) })
			}
			select {
			case <-barrier:
			case <-time.After(2 * time.Second):
				t.Error("ReadMany catalog fetches did not run concurrently")
			case <-r.Context().Done():
				inFlight.Add(-1)
				return
			}
			inFlight.Add(-1)
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/download/stable/index.json") {
			repo := strings.TrimPrefix(r.URL.Path, "/api/v1/repositories/")
			repo = strings.TrimSuffix(repo, "/download/stable/index.json")
			seq := int64(repo[1] - '0')
			json.NewEncoder(w).Encode(Index{
				Schema:    1,
				Channel:   "stable",
				Sequence:  seq,
				Generated: time.Now().UTC(),
				Artifacts: []Artifact{},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client, err := New(srv.URL, token, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}

	// Empty input makes zero HTTP requests.
	empty, err := client.ReadMany(t.Context(), nil, "stable")
	if err != nil || len(empty) != 0 || page1Reqs.Load() != 0 {
		t.Fatalf("empty ReadMany: (%v, %v, reqs=%d)", empty, err, page1Reqs.Load())
	}

	// Batch read preserves input order and paginates once.
	order := []string{"r5", "r1", "r4", "r2", "r3"}
	indices, err := client.ReadMany(t.Context(), order, "stable")
	if err != nil {
		t.Fatal(err)
	}
	if len(indices) != len(order) {
		t.Fatalf("got %d indices, want %d", len(indices), len(order))
	}
	for i, repo := range order {
		wantSeq := int64(repo[1] - '0')
		if indices[i].Sequence != wantSeq {
			t.Fatalf("indices[%d].Sequence = %d, want %d", i, indices[i].Sequence, wantSeq)
		}
	}
	if page1Reqs.Load() != 1 || page2Reqs.Load() != 1 {
		t.Fatalf("pagination requests page1=%d page2=%d, want 1 each", page1Reqs.Load(), page2Reqs.Load())
	}
	if peak.Load() < 2 {
		t.Fatalf("expected concurrent ReadMany fetches, peak = %d", peak.Load())
	}

	// Unavailable repository returns ErrAccess.
	if _, err := client.ReadMany(t.Context(), []string{"r1", "missing-repo"}, "stable"); err != ErrAccess {
		t.Fatalf("missing repo err = %v, want ErrAccess", err)
	}

	// Unavailable channel returns ErrAccess.
	if _, err := client.ReadMany(t.Context(), []string{"r1", "nochan"}, "stable"); err != ErrAccess {
		t.Fatalf("missing channel err = %v, want ErrAccess", err)
	}
}

func BenchmarkDiscover150Repos50ms(b *testing.B) {
	const (
		totalRepos = 150
		pageSize   = 100
		delay      = 50 * time.Millisecond
	)
	page1 := make([]map[string]string, 0, pageSize)
	page2 := make([]map[string]string, 0, totalRepos-pageSize)
	for i := 0; i < totalRepos; i++ {
		entry := map[string]string{"key": fmt.Sprintf("repo-%03d", i)}
		if i < pageSize {
			page1 = append(page1, entry)
		} else {
			page2 = append(page2, entry)
		}
	}
	page1Body, _ := json.Marshal(map[string]any{
		"items":      page1,
		"pagination": map[string]int{"page": 1, "total_pages": 2},
	})
	page2Body, _ := json.Marshal(map[string]any{
		"items":      page2,
		"pagination": map[string]int{"page": 2, "total_pages": 2},
	})
	catalogBody := []byte(`{"schemaVersion":1,"channels":["stable"]}`)

	token := rand.Text()
	var requests atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		time.Sleep(delay)
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/repositories" {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			switch page {
			case 1:
				w.Write(page1Body)
			case 2:
				w.Write(page2Body)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/repositories/") && strings.HasSuffix(r.URL.Path, "/download/catalog.json") {
			w.Write(catalogBody)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 16
	client, err := New(srv.URL, token, transport)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	var totalDuration time.Duration
	for b.Loop() {
		requests.Store(0)
		start := time.Now()
		catalogs, err := client.Discover(b.Context())
		elapsed := time.Since(start)
		if err != nil {
			b.Fatal(err)
		}
		if len(catalogs) != totalRepos {
			b.Fatalf("got %d catalogs, want %d", len(catalogs), totalRepos)
		}
		totalDuration += elapsed
	}
	b.StopTimer()
	b.ReportMetric(float64(totalDuration.Milliseconds())/float64(b.N), "wall-ms/op")
	b.ReportMetric(float64(requests.Load()), "http-reqs/op")
}
