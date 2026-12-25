package hosting

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func TestDeployBatchReadsAndConcurrency(t *testing.T) {
	const totalRepos = 8
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(w, "concurrent deploy ok")
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	archiveBytes := archive.Bytes()
	archiveSHA := fmt.Sprintf("%x", sha256.Sum256(archiveBytes))

	artifact := releases.Artifact{
		Kind:      "static",
		Component: "site",
		Version:   "1.0.0",
		Path:      "objects/1.zip",
		OS:        "*",
		Arch:      "*",
		Size:      int64(len(archiveBytes)),
		SHA:       archiveSHA,
	}
	artifact.Compatibility.Standalone = true
	artifact.Source.ID = "test"
	artifact.Source.Ref = "refs/heads/main"
	artifact.Source.Commit = strings.Repeat("c", 40)

	idx := releases.Index{
		Schema:    1,
		Channel:   "stable",
		Sequence:  1,
		Generated: time.Now().UTC(),
		Artifacts: []releases.Artifact{artifact},
	}
	idxBody, _ := json.Marshal(idx)
	catalogBody := []byte(`{"schemaVersion":1,"channels":["stable"]}`)

	page1 := make([]map[string]string, 0, 4)
	page2 := make([]map[string]string, 0, 4)
	required := make([]string, 0, totalRepos-1)
	for i := 0; i < totalRepos; i++ {
		key := fmt.Sprintf("repo-%02d", i)
		if i > 0 {
			required = append(required, key)
		}
		entry := map[string]string{"key": key}
		if i < 4 {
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

	token := rand.Text()
	var page1Reqs, page2Reqs atomic.Int64
	var catalogInFlight, catalogPeak atomic.Int64
	var indexInFlight, indexPeak atomic.Int64
	catalogBarrier := make(chan struct{})
	indexBarrier := make(chan struct{})
	var catalogBarrierOnce, indexBarrierOnce sync.Once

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
				w.Write(page1Body)
			case 2:
				page2Reqs.Add(1)
				w.Write(page2Body)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		if strings.HasSuffix(r.URL.Path, "/download/catalog.json") {
			cur := catalogInFlight.Add(1)
			for {
				prev := catalogPeak.Load()
				if cur <= prev || catalogPeak.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				catalogBarrierOnce.Do(func() { close(catalogBarrier) })
			}
			select {
			case <-catalogBarrier:
			case <-time.After(2 * time.Second):
				t.Error("Host.Deploy catalog fetches did not run concurrently")
			case <-r.Context().Done():
				catalogInFlight.Add(-1)
				return
			}
			catalogInFlight.Add(-1)
			w.Write(catalogBody)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/download/stable/index.json") {
			cur := indexInFlight.Add(1)
			for {
				prev := indexPeak.Load()
				if cur <= prev || indexPeak.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				indexBarrierOnce.Do(func() { close(indexBarrier) })
			}
			select {
			case <-indexBarrier:
			case <-time.After(2 * time.Second):
				t.Error("Host.Deploy index fetches did not run concurrently")
			case <-r.Context().Done():
				indexInFlight.Add(-1)
				return
			}
			indexInFlight.Add(-1)
			w.Write(idxBody)
			return
		}
		if r.URL.Path == "/api/v1/repositories/repo-00/download/objects/1.zip" {
			w.Write(archiveBytes)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	db, err := state.Open(filepath.Join(t.TempDir(), "private"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		t.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		t.Fatal(err)
	}
	if err = db.SetSource("owner", "lab", "store", srv.URL, token); err != nil {
		t.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		t.Fatal(err)
	}

	err = host.Deploy(t.Context(), owner, "lab", Approval{
		App:    "site",
		Create: true,
		Release: state.Release{
			Required:   required,
			Source:     "store",
			Repository: "repo-00",
			Channel:    "stable",
			Component:  "site",
			Version:    artifact.Version,
			SHA:        artifact.SHA,
			Commit:     artifact.Source.Commit,
		},
	}, srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}

	// Static deploy runs initial read + recheck = 2 pagination passes total (1 per pass).
	if page1Reqs.Load() != 2 || page2Reqs.Load() != 2 {
		t.Fatalf("pagination requests page1=%d page2=%d, want 2 each (1 per read pass)", page1Reqs.Load(), page2Reqs.Load())
	}
	if catalogPeak.Load() < 2 {
		t.Fatalf("catalog peak concurrency = %d, want >= 2", catalogPeak.Load())
	}
	if indexPeak.Load() < 2 {
		t.Fatalf("index peak concurrency = %d, want >= 2", indexPeak.Load())
	}

	rec := httptest.NewRecorder()
	host.ServeHTTP(rec, httptest.NewRequest("GET", "http://example.test/lab/site/", nil))
	if rec.Body.String() != "concurrent deploy ok" {
		t.Fatalf("served body = %q, want %q", rec.Body.String(), "concurrent deploy ok")
	}
}

func BenchmarkDeploy32Repos50ms(b *testing.B) {
	const (
		totalRepos = 32
		delay      = 50 * time.Millisecond
	)

	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	w, err := z.Create("index.html")
	if err != nil {
		b.Fatal(err)
	}
	fmt.Fprint(w, "site benchmark")
	if err = z.Close(); err != nil {
		b.Fatal(err)
	}
	archiveBytes := archive.Bytes()
	archiveSHA := fmt.Sprintf("%x", sha256.Sum256(archiveBytes))

	artifact := releases.Artifact{
		Kind:      "static",
		Component: "site",
		Version:   "1.0.0",
		Path:      "objects/1.zip",
		OS:        "*",
		Arch:      "*",
		Size:      int64(len(archiveBytes)),
		SHA:       archiveSHA,
	}
	artifact.Compatibility.Standalone = true
	artifact.Source.ID = "bench"
	artifact.Source.Ref = "refs/heads/main"
	artifact.Source.Commit = strings.Repeat("a", 40)

	idx := releases.Index{
		Schema:    1,
		Channel:   "stable",
		Sequence:  1,
		Generated: time.Now().UTC(),
		Artifacts: []releases.Artifact{artifact},
	}
	idxBody, _ := json.Marshal(idx)
	catalogBody := []byte(`{"schemaVersion":1,"channels":["stable"]}`)

	// Distribute 32 repositories across 2 pages (16 per page).
	page1 := make([]map[string]string, 0, 16)
	page2 := make([]map[string]string, 0, 16)
	required := make([]string, 0, totalRepos-1)
	for i := 0; i < totalRepos; i++ {
		key := fmt.Sprintf("repo-%02d", i)
		if i > 0 {
			required = append(required, key)
		}
		entry := map[string]string{"key": key}
		if i < 16 {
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
		if strings.HasSuffix(r.URL.Path, "/download/catalog.json") {
			w.Write(catalogBody)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/download/stable/index.json") {
			w.Write(idxBody)
			return
		}
		if r.URL.Path == "/api/v1/repositories/repo-00/download/objects/1.zip" {
			w.Write(archiveBytes)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 16

	db, err := state.Open(filepath.Join(b.TempDir(), "private"), "")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	if err = db.Claim(state.Account{Username: "owner", Salt: []byte{1}, Hash: []byte{2}}); err != nil {
		b.Fatal(err)
	}
	_, owner, err := db.Lookup("owner")
	if err != nil {
		b.Fatal(err)
	}
	if _, err = db.CreateEnvironment("owner", "lab", "Lab"); err != nil {
		b.Fatal(err)
	}
	if err = db.SetSource("owner", "lab", "store", srv.URL, token); err != nil {
		b.Fatal(err)
	}
	host, err := New(db, "example.test")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	var totalDuration time.Duration
	iter := 0
	for b.Loop() {
		requests.Store(0)
		appKey := fmt.Sprintf("site-%d", iter)
		iter++
		start := time.Now()
		err := host.Deploy(b.Context(), owner, "lab", Approval{
			App:    appKey,
			Create: true,
			Release: state.Release{
				Required:   append([]string(nil), required...),
				Source:     "store",
				Repository: "repo-00",
				Channel:    "stable",
				Component:  "site",
				Version:    artifact.Version,
				SHA:        artifact.SHA,
				Commit:     artifact.Source.Commit,
			},
		}, transport)
		elapsed := time.Since(start)
		if err != nil {
			b.Fatal(err)
		}
		totalDuration += elapsed
	}
	b.StopTimer()
	b.ReportMetric(float64(totalDuration.Milliseconds())/float64(b.N), "wall-ms/op")
	b.ReportMetric(float64(requests.Load()), "http-reqs/op")
}
