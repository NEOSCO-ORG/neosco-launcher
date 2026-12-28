package traffic

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/state"
)

func testWAFBundle(version, ruleID, pattern string) WAFBundle {
	return WAFBundle{
		Schema:      1,
		Version:     version,
		PublishedAt: "2026-12-26T12:00:00Z",
		Categories: []WAFCategory{
			{ID: "sqli", Name: "SQL Injection"},
			{ID: "xss", Name: "Cross-Site Scripting"},
		},
		Rules: []WAFRule{
			{
				ID:       ruleID,
				Category: "xss",
				Pattern:  pattern,
				Targets:  []string{"path", "query", "body", "headers", "cookies"},
				Paranoia: 1,
				Score:    5,
			},
		},
	}
}

func TestParseWAFBundleURLAndKeys(t *testing.T) {
	for _, raw := range []string{"", " ", "off", "OFF"} {
		got, err := ParseWAFBundleURL(raw)
		if err != nil || got != "" {
			t.Fatalf("ParseWAFBundleURL(%q) = %q, %v", raw, got, err)
		}
	}
	validURL := "https://rules.example.test/waf/latest.json"
	if got, err := ParseWAFBundleURL(validURL); err != nil || got != validURL {
		t.Fatalf("expected valid URL, got %q, %v", got, err)
	}
	for _, bad := range []string{
		"http://rules.example.test/latest.json",
		"https://rules.example.test/latest.txt",
		"https://user:pass@rules.example.test/latest.json",
		"https://rules.example.test/latest.json?v=1",
		"https://rules.example.test/latest.json#frag",
	} {
		if _, err := ParseWAFBundleURL(bad); !errors.Is(err, ErrWAFBundleURL) {
			t.Fatalf("expected ErrWAFBundleURL for %q, got %v", bad, err)
		}
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseWAFPublicKeys(base64.StdEncoding.EncodeToString(pub))
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("ParseWAFPublicKeys failed: %v", err)
	}
	if _, err := ParseWAFPublicKeys("not-a-valid-key"); !errors.Is(err, ErrWAFBundleKey) {
		t.Fatalf("expected ErrWAFBundleKey, got %v", err)
	}
}

func TestWAFBundleOfflineStartupAndZeroOutbound(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	status := e.WAFStatus()
	if status.Source != "embedded" || status.Version == "" || status.Rules == 0 || status.Failed {
		t.Fatalf("unexpected embedded startup status: %+v", status)
	}

	var hits atomic.Int32
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, errors.New("outbound request should not happen")
	})
	if err := e.ConfigureWAFBundle("", nil, transport); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	e.RunWAFRefresh(ctx)
	if hits.Load() != 0 {
		t.Fatalf("expected zero outbound requests when remote refresh is disabled, got %d", hits.Load())
	}
}

func TestWAFBundleSignedRefreshCacheAndInvalidation(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignWAFBundle(testWAFBundle("2026.12.99", "zero-day-probe", `(?i)zero-day-exploit-marker`), priv)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(signed)
	}))
	defer srv.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle(srv.URL+"/bundle.json", []ed25519.PublicKey{pub}, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}

	// Populate policy cache before refresh; embedded bundle should not match zero-day-exploit-marker.
	before := e.lookup("", "")
	if _, score := before.inspect("/", "q=zero-day-exploit-marker", ""); score != 0 {
		t.Fatalf("expected embedded bundle not to match zero-day marker, got %d", score)
	}

	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("RefreshWAFBundle failed: %v", err)
	}

	status := e.WAFStatus()
	if status.Source != "cached" || status.Version != "2026.12.99" || status.Rules != 1 || status.UpdatedAt == 0 || status.Failed {
		t.Fatalf("unexpected cached status after refresh: %+v", status)
	}

	// Policy cache must have been invalidated so the new signed bundle rule is active immediately.
	after := e.lookup("", "")
	matches, score := after.inspect("/", "q=zero-day-exploit-marker", "")
	if score != 5 || len(matches) != 1 || matches[0].ID != "zero-day-probe" {
		t.Fatalf("expected updated rule to match immediately, got score=%d matches=%v", score, matches)
	}

	// Restarting Engine with the same data directory and pinned key loads the verified cached bundle.
	e2, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := e2.ConfigureWAFBundle("", []ed25519.PublicKey{pub}, nil); err != nil {
		t.Fatal(err)
	}
	if st2 := e2.WAFStatus(); st2.Source != "cached" || st2.Version != "2026.12.99" || st2.Failed {
		t.Fatalf("expected cached bundle to survive restart, got %+v", st2)
	}
}

func TestWAFBundleRejectsInvalidAndPreservesActive(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	validSigned, err := SignWAFBundle(testWAFBundle("2026.12.10", "good-rule", `good-marker`), priv)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeySigned, err := SignWAFBundle(testWAFBundle("2026.12.11", "other-rule", `other-marker`), otherPriv)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered signature envelope
	var tamperedEnv WAFBundleEnvelope
	_ = json.Unmarshal(validSigned, &tamperedEnv)
	tamperedEnv.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	tamperedBytes, _ := json.Marshal(tamperedEnv)

	// Signed envelope with invalid regex (signed directly bypassing SignWAFBundle validation)
	signRaw := func(payload []byte) []byte {
		sig := ed25519.Sign(priv, payload)
		out, _ := json.Marshal(WAFBundleEnvelope{
			Payload:   base64.StdEncoding.EncodeToString(payload),
			Signature: base64.StdEncoding.EncodeToString(sig),
		})
		return out
	}
	badRegexPayload, _ := json.Marshal(testWAFBundle("2026.12.12", "bad-re", `[unclosed`))
	emptyMatchPayload, _ := json.Marshal(testWAFBundle("2026.12.13", "empty-re", `(?:abc)?`))

	var responseBody atomic.Value
	responseBody.Store(validSigned)
	var responseStatus atomic.Int32
	responseStatus.Store(http.StatusOK)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(responseStatus.Load()))
		_, _ = w.Write(responseBody.Load().([]byte))
	}))
	defer srv.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle(srv.URL+"/bundle.json", []ed25519.PublicKey{pub}, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("initial valid refresh failed: %v", err)
	}

	cases := []struct {
		name    string
		status  int
		body    []byte
		wantErr error
	}{
		{"tampered-signature", http.StatusOK, tamperedBytes, ErrWAFBundleSignature},
		{"wrong-key", http.StatusOK, wrongKeySigned, ErrWAFBundleSignature},
		{"malformed-json", http.StatusOK, []byte("{not json"), ErrWAFBundleSchema},
		{"invalid-regex", http.StatusOK, signRaw(badRegexPayload), ErrWAFBundleRegex},
		{"empty-matching-regex", http.StatusOK, signRaw(emptyMatchPayload), ErrWAFBundleRegex},
		{"http-error", http.StatusInternalServerError, []byte("err"), errWAFBundleDownload},
		{"oversized-body", http.StatusOK, []byte(strings.Repeat("x", maxWAFBundleBytes+10)), errWAFBundleLimit},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			responseStatus.Store(int32(tc.status))
			responseBody.Store(tc.body)
			err := e.RefreshWAFBundle(context.Background(), "owner")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
			st := e.WAFStatus()
			if !st.Failed || st.Error == "" {
				t.Fatalf("expected failed status with error message, got %+v", st)
			}
			if st.Version != "2026.12.10" || st.Source != "cached" {
				t.Fatalf("active bundle was replaced on failure: %+v", st)
			}
		})
	}

	// Corrupt cache file on disk falls back cleanly to embedded baseline on startup.
	if err := os.WriteFile(filepath.Join(db.DataDir(), wafBundleCacheFile), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	eCorrupt, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	st := eCorrupt.WAFStatus()
	if st.Source != "embedded" || !st.Failed || st.Rules == 0 {
		t.Fatalf("expected embedded fallback with failed flag on corrupt cache, got %+v", st)
	}
}

func TestRunWAFRefreshDownloadsAutomatically(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignWAFBundle(testWAFBundle("2026.12.50", "auto-rule", `auto-marker`), priv)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(signed)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle(srv.URL+"/bundle.json", []ed25519.PublicKey{pub}, srv.Client().Transport); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		e.RunWAFRefresh(ctx)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("background WAF refresh did not download")
	}
	deadline := time.Now().Add(2 * time.Second)
	for e.WAFStatus().Version != "2026.12.50" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-exited
	if st := e.WAFStatus(); st.Version != "2026.12.50" || st.Source != "cached" {
		t.Fatalf("unexpected status after background refresh: %+v", st)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
