package traffic

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func countryArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		content := files[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCountrySourcesConfiguration(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
		bad  bool
	}{
		{"", 2, false},
		{"off", 0, false},
		{" OFF ", 0, false},
		{"https://mirror.example.test/v4.tar.gz, https://mirror.example.test/v6.tar.gz", 2, false},
		{"http://mirror.example.test/v4.tar.gz", 0, true},
		{"https://user:pass@mirror.example.test/v4.tar.gz", 0, true},
		{"https://mirror.example.test/v4.tar.gz?x=1", 0, true},
		{"https://mirror.example.test/v4.zip", 0, true},
		{strings.Repeat("https://a.test/x.tar.gz,", 9), 0, true},
	} {
		got, err := ParseCountrySources(tc.raw)
		if tc.bad {
			if !errors.Is(err, ErrCountrySource) {
				t.Fatal("accepted invalid sources", tc.raw, err)
			}
			continue
		}
		if err != nil || len(got) != tc.want {
			t.Fatal("parse sources", tc.raw, got, err)
		}
	}
}

func TestCappedReaderRejectsOversize(t *testing.T) {
	reader := &cappedReader{r: bytes.NewReader(make([]byte, 20)), limit: 10}
	_, err := io.ReadAll(reader)
	if !errors.Is(err, errCountryLimit) || !reader.exceeded {
		t.Fatal("oversize stream accepted", err)
	}
	exact := &cappedReader{r: bytes.NewReader(make([]byte, 10)), limit: 10}
	if _, err = io.ReadAll(exact); err != nil {
		t.Fatal("exact-size stream rejected", err)
	}
}

func TestRefreshCountriesDownloadsAndPublishesCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if status := e.CountryStatus(); status.Networks != 0 || status.Failed {
		t.Fatal("unexpected initial status", status)
	}
	v4 := countryArchive(t, map[string]string{
		"./ca.zone":   "192.0.2.0/24\n192.0.2.128/25\n",
		"./zz.zone":   "192.0.2.0/24\n",
		"./README":    "ignored\n",
		"./MD5SUM":    "ignored\n",
		"./.hidden":   "ignored\n",
		"./de.zone":   "# comment\n198.51.100.0/24\n",
		"./notazone":  "",
		"./zz.zone2":  "",
		"./ca.zone.1": "",
	})
	v6 := countryArchive(t, map[string]string{
		"./ca.zone": "2001:db8::/32\n",
		"./de.zone": "2001:db8:1::/48\n",
	})
	paths := map[string][]byte{"/v4.tar.gz": v4, "/v6.tar.gz": v6}
	fail := atomic.Bool{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		data, ok := paths[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	sources := []string{server.URL + "/v4.tar.gz", server.URL + "/v6.tar.gz"}
	if err = e.ConfigureCountrySources(sources, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if err = e.RefreshCountries(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	status := e.CountryStatus()
	if status.Networks != 5 || status.Failed || status.UpdatedAt == 0 || status.Error != "" {
		t.Fatal("unexpected status after refresh", status)
	}
	data, err := os.ReadFile(filepath.Join(dir, "geoip.csv"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"Powered by IPDENY.COM IP database.", "https://www.ipdeny.com/", "network,country", "192.0.2.0/24,CA", "192.0.2.128/25,CA", "198.51.100.0/24,DE", "2001:db8::/32,CA", "2001:db8:1::/48,DE"} {
		if !strings.Contains(text, want) {
			t.Fatal("generated cache missing", want, text[:min(len(text), 300)])
		}
	}
	if strings.Contains(text, "ZZ") || strings.Contains(text, "222") {
		t.Fatal("invalid zone included")
	}
	if info, err := os.Stat(filepath.Join(dir, "geoip.csv")); err != nil || (os.PathSeparator != '\\' && info.Mode().Perm() != 0600) {
		t.Fatal("cache permissions", info, err)
	}
	// A fresh engine loads the downloaded cache without contacting any source.
	loaded, err := New(db)
	if err != nil || loaded.CountryStatus().Networks != 5 || loaded.CountryStatus().Failed {
		t.Fatal("cache not loaded on startup", loaded.CountryStatus(), err)
	}
	if e.countryDataDue(time.Now()) {
		t.Fatal("fresh cache treated as stale")
	}
	old := time.Now().Add(-48 * time.Hour)
	if err = os.Chtimes(filepath.Join(dir, "geoip.csv"), old, old); err != nil {
		t.Fatal(err)
	}
	if !e.countryDataDue(time.Now()) {
		t.Fatal("stale cache not detected")
	}

	// A failed refresh preserves the active snapshot and reports the error.
	fail.Store(true)
	if err = e.RefreshCountries(context.Background(), "owner"); err == nil {
		t.Fatal("failed refresh succeeded")
	}
	status = e.CountryStatus()
	if status.Networks != 5 || !status.Failed || !strings.Contains(status.Error, "unreachable") {
		t.Fatal("failed refresh lost active data", status)
	}
	if e.lookupCountryMessage("192.0.2.6") != "CA" {
		t.Fatal("previous snapshot no longer active")
	}
	fail.Store(false)
	if err = e.RefreshCountries(context.Background(), "owner"); err != nil {
		t.Fatal(err)
	}
	status = e.CountryStatus()
	if status.Networks != 5 || status.Failed || status.Error != "" {
		t.Fatal("recovery did not clear failure", status)
	}
}

func (e *Engine) lookupCountryMessage(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	code, _ := e.lookupCountry(&policy{Settings: Settings{AllowCountries: []string{"CA"}}}, addr)
	return code
}

func TestRefreshCountriesRejectsInvalidArchiveAndPreservesCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = os.WriteFile(filepath.Join(dir, "geoip.csv"), []byte("192.0.2.0/24,CA\n"), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := New(db)
	if err != nil || e.CountryStatus().Networks != 1 {
		t.Fatal("startup cache", e.CountryStatus(), err)
	}
	onlyV4 := countryArchive(t, map[string]string{"./ca.zone": "192.0.2.0/24\n"})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write(onlyV4)
	}))
	defer server.Close()
	sources := []string{server.URL + "/v4.tar.gz", server.URL + "/v6.tar.gz"}
	if err = e.ConfigureCountrySources(sources, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if err = e.RefreshCountries(context.Background(), "owner"); !errors.Is(err, errCountryArchive) {
		t.Fatal("archive without IPv6 accepted", err)
	}
	status := e.CountryStatus()
	if status.Networks != 1 || !status.Failed || status.Error != errCountryArchive.Error() {
		t.Fatal("invalid archive lost cache", status)
	}
	data, err := os.ReadFile(filepath.Join(dir, "geoip.csv"))
	if err != nil || string(data) != "192.0.2.0/24,CA\n" {
		t.Fatal("cache overwritten by invalid archive", string(data), err)
	}

	// Conflicting duplicate prefixes and malformed lines are rejected.
	for _, badV4 := range [][]byte{
		countryArchive(t, map[string]string{"./ca.zone": "192.0.2.1/24\n"}),
		countryArchive(t, map[string]string{"./ca.zone": "192.0.2.0/24\n", "./de.zone": "192.0.2.0/24\n"}),
		countryArchive(t, map[string]string{"./ca.zone": "not-a-prefix\n"}),
	} {
		bad := badV4
		badServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "v6") {
				w.Write(countryArchive(t, map[string]string{"./ca.zone": "2001:db8::/32\n"}))
				return
			}
			w.Write(bad)
		}))
		if err = e.ConfigureCountrySources([]string{badServer.URL + "/v4.tar.gz", badServer.URL + "/v6.tar.gz"}, badServer.Client().Transport); err != nil {
			badServer.Close()
			t.Fatal(err)
		}
		if err = e.RefreshCountries(context.Background(), "owner"); !errors.Is(err, errCountryArchive) {
			badServer.Close()
			t.Fatal("invalid archive accepted", err)
		}
		badServer.Close()
	}
}

func TestRunCountryRefreshDownloadsAutomatically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	db, err := state.Open(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	v4 := countryArchive(t, map[string]string{"./ca.zone": "192.0.2.0/24\n"})
	v6 := countryArchive(t, map[string]string{"./ca.zone": "2001:db8::/32\n"})
	served := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "v4") {
			w.Write(v4)
		} else {
			w.Write(v6)
		}
		select {
		case served <- struct{}{}:
		default:
		}
	}))
	defer server.Close()
	if err = e.ConfigureCountrySources([]string{server.URL + "/v4.tar.gz", server.URL + "/v6.tar.gz"}, server.Client().Transport); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.RunCountryRefresh(ctx)
	}()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("automatic refresh did not start")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status := e.CountryStatus()
		if status.Networks == 2 && !status.Failed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("automatic refresh did not publish", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("country refresh worker did not stop")
	}
	// Disabled sources cause the worker to wait for cancellation until asked to stop.
	if err = e.ConfigureCountrySources(nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		e.RunCountryRefresh(ctx2)
	}()
	cancel2()
	select {
	case <-done2:
	case <-time.After(5 * time.Second):
		t.Fatal("disabled country worker did not stop")
	}
}

func TestCountryStatusJSONIncludesError(t *testing.T) {
	data, err := json.Marshal(CountryStatus{Networks: 3, Failed: true, UpdatedAt: 123, Error: "boom"})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"networks":3`, `"failed":true`, `"updatedAt":123`, `"error":"boom"`} {
		if !strings.Contains(string(data), field) {
			t.Fatal("missing json field", field, string(data))
		}
	}
}
