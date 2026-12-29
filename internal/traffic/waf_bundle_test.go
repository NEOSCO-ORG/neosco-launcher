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

// Keep signed fixtures ordered relative to the shipped rules as the baseline advances.
func testBundleVersion(revision string) string {
	return embeddedWAFBundle().version + "." + revision
}

func testBundleTime(offset time.Duration) string {
	return embeddedWAFBundle().publishedAtTime.Add(offset).Format(time.RFC3339)
}

func testWAFBundle(version, ruleID, pattern string) WAFBundle {
	return WAFBundle{
		Schema:      1,
		Version:     version,
		PublishedAt: testBundleTime(time.Hour),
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
	if err := db.SavePolicy("owner", "*", `{"wafProfile":"curated"}`); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignWAFBundle(testWAFBundle(testBundleVersion("99"), "zero-day-probe", `(?i)zero-day-exploit-marker`), priv)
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
	if status.Source != "cached" || status.Version != testBundleVersion("99") || status.Rules != 1 || status.UpdatedAt == 0 || status.Failed {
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
	if st2 := e2.WAFStatus(); st2.Source != "cached" || st2.Version != testBundleVersion("99") || st2.Failed {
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

	validSigned, err := SignWAFBundle(testWAFBundle(testBundleVersion("10"), "good-rule", `good-marker`), priv)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeySigned, err := SignWAFBundle(testWAFBundle(testBundleVersion("11"), "other-rule", `other-marker`), otherPriv)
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
	badRegexPayload, _ := json.Marshal(testWAFBundle(testBundleVersion("12"), "bad-re", `[unclosed`))
	emptyMatchPayload, _ := json.Marshal(testWAFBundle(testBundleVersion("13"), "empty-re", `(?:abc)?`))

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
			if st.Version != testBundleVersion("10") || st.Source != "cached" {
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
	signed, err := SignWAFBundle(testWAFBundle(testBundleVersion("50"), "auto-rule", `auto-marker`), priv)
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
	for e.WAFStatus().Version != testBundleVersion("50") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-exited
	if st := e.WAFStatus(); st.Version != testBundleVersion("50") || st.Source != "cached" {
		t.Fatalf("unexpected status after background refresh: %+v", st)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWAFBundlePrevalidationRejectsIncompatiblePolicies(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Seed stored policies:
	// - "*" disables legacy curated rule "script-element"
	// - "lab/api" defines custom rule "custom-probe"
	if err := db.SavePolicy("owner", "*", `{"disabledRules":["script-element"]}`); err != nil {
		t.Fatal(err)
	}
	if err := db.SavePolicy("owner", "lab", `{"waf":"block"}`); err != nil {
		t.Fatal(err)
	}
	if err := db.SavePolicy("owner", "lab/api", `{"rules":["custom-probe:5:custom-secret"]}`); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Compatible newer bundle keeps "script-element" and does not collide with "custom-probe".
	compatBundle := WAFBundle{
		Schema:      1,
		Version:     testBundleVersion("10"),
		PublishedAt: testBundleTime(time.Hour),
		Categories: []WAFCategory{
			{ID: "xss", Name: "Cross-Site Scripting"},
		},
		Rules: []WAFRule{
			{
				ID:       "script-element",
				Category: "xss",
				Pattern:  `(?i)<\s*script`,
				Targets:  []string{"path", "query", "body"},
				Paranoia: 1,
				Score:    5,
			},
		},
	}
	compatSigned, err := SignWAFBundle(compatBundle, priv)
	if err != nil {
		t.Fatal(err)
	}

	// Incompatible bundle 1: removes "script-element" referenced in "*" DisabledRules.
	removedRuleBundle := WAFBundle{
		Schema:      1,
		Version:     testBundleVersion("11"),
		PublishedAt: testBundleTime(2 * time.Hour),
		Categories:  []WAFCategory{{ID: "xss", Name: "Cross-Site Scripting"}},
		Rules: []WAFRule{
			{
				ID:       "other-rule",
				Category: "xss",
				Pattern:  `other-marker`,
				Targets:  []string{"query"},
				Paranoia: 1,
				Score:    5,
			},
		},
	}
	removedRuleSigned, err := SignWAFBundle(removedRuleBundle, priv)
	if err != nil {
		t.Fatal(err)
	}

	// Incompatible bundle 2: keeps "script-element" but collides with custom rule ID "custom-probe" in "lab/api".
	collidingBundle := WAFBundle{
		Schema:      1,
		Version:     testBundleVersion("12"),
		PublishedAt: testBundleTime(3 * time.Hour),
		Categories:  []WAFCategory{{ID: "xss", Name: "Cross-Site Scripting"}},
		Rules: []WAFRule{
			{
				ID:       "script-element",
				Category: "xss",
				Pattern:  `(?i)<\s*script`,
				Targets:  []string{"path", "query", "body"},
				Paranoia: 1,
				Score:    5,
			},
			{
				ID:       "custom-probe",
				Category: "xss",
				Pattern:  `colliding-marker`,
				Targets:  []string{"query"},
				Paranoia: 1,
				Score:    5,
			},
		},
	}
	collidingSigned, err := SignWAFBundle(collidingBundle, priv)
	if err != nil {
		t.Fatal(err)
	}

	var responseBody atomic.Value
	responseBody.Store(compatSigned)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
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
		t.Fatalf("compatible bundle refresh failed: %v", err)
	}

	cachePath := filepath.Join(db.DataDir(), wafBundleCacheFile)
	origCacheBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}

	// Helper to assert live admission still returns HTTP 200 (not 503).
	assertLiveTrafficOK := func(t *testing.T, env, app string) {
		t.Helper()
		p := e.lookup(env, app)
		if p.Invalid {
			t.Fatalf("scope %s/%s entered Invalid state", env, app)
		}
		req := httptest.NewRequest(http.MethodGet, "https://app.example.test/health", nil)
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()
		adm := e.Admit(rec, req, env, app, "health")
		if adm == nil {
			t.Fatalf("expected request for %s/%s to be admitted, got HTTP %d", env, app, rec.Code)
		}
		adm.Close()
	}

	assertLiveTrafficOK(t, "lab", "api")

	// 1. Removed DisabledRules ID is rejected before disk write.
	responseBody.Store(removedRuleSigned)
	err = e.RefreshWAFBundle(context.Background(), "owner")
	if !errors.Is(err, ErrWAFBundleIncompatible) {
		t.Fatalf("expected ErrWAFBundleIncompatible for removed rule, got %v", err)
	}
	st := e.WAFStatus()
	if !st.Failed || st.Version != testBundleVersion("10") || !strings.Contains(st.Error, "*") {
		t.Fatalf("expected failed status keeping the compatible bundle and mentioning affected scope '*', got %+v", st)
	}
	afterBytes, err := os.ReadFile(cachePath)
	if err != nil || string(afterBytes) != string(origCacheBytes) {
		t.Fatal("waf-rules.json was modified despite rejected incompatible bundle")
	}
	assertLiveTrafficOK(t, "lab", "api")

	// 2. Colliding custom rule ID in lab/api is rejected before disk write.
	responseBody.Store(collidingSigned)
	err = e.RefreshWAFBundle(context.Background(), "owner")
	if !errors.Is(err, ErrWAFBundleIncompatible) {
		t.Fatalf("expected ErrWAFBundleIncompatible for colliding custom rule, got %v", err)
	}
	st = e.WAFStatus()
	if !st.Failed || st.Version != testBundleVersion("10") || !strings.Contains(st.Error, "lab/api") {
		t.Fatalf("expected failed status keeping the compatible bundle and mentioning 'lab/api', got %+v", st)
	}
	afterBytes, err = os.ReadFile(cachePath)
	if err != nil || string(afterBytes) != string(origCacheBytes) {
		t.Fatal("waf-rules.json was modified despite rejected colliding bundle")
	}
	assertLiveTrafficOK(t, "lab", "api")

	// 3. Offline loadWAFBundle also rejects an incompatible file placed on disk.
	if err := os.WriteFile(cachePath, collidingSigned, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle("", []ed25519.PublicKey{pub}, nil); err != nil {
		t.Fatal(err)
	}
	err = e.RefreshWAFBundle(context.Background(), "owner")
	if !errors.Is(err, ErrWAFBundleIncompatible) {
		t.Fatalf("expected offline reload to reject incompatible cache, got %v", err)
	}
	if st := e.WAFStatus(); st.Version != testBundleVersion("10") || !st.Failed || !strings.Contains(st.Error, "lab/api") {
		t.Fatalf("unexpected status after rejected offline reload: %+v", st)
	}
	assertLiveTrafficOK(t, "lab", "api")
}

func TestWAFBundleAntiRollback(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	makeSigned := func(version, publishedAt, ruleID string) []byte {
		t.Helper()
		b := testWAFBundle(version, ruleID, ruleID+"-marker")
		b.PublishedAt = publishedAt
		raw, err := SignWAFBundle(b, priv)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	olderThanEmbeddedTime := makeSigned(testBundleVersion("5"), testBundleTime(-time.Second), "old-time")
	olderThanEmbeddedVer := makeSigned("0.0.0", testBundleTime(time.Hour), "old-ver")
	missingPublishedAt := makeSigned(testBundleVersion("5"), "", "missing-ts")
	v10 := makeSigned(testBundleVersion("10"), testBundleTime(12*time.Hour), "v10-rule")
	v9LowerNumeric := makeSigned(testBundleVersion("9"), testBundleTime(24*time.Hour), "v9-rule")
	v11EarlierTime := makeSigned(testBundleVersion("11"), testBundleTime(12*time.Hour-time.Second), "v11-old-ts")

	var responseBody atomic.Value
	responseBody.Store(olderThanEmbeddedTime)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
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

	// Reject bundles older than embedded baseline.
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"earlier-publishedAt-than-embedded", olderThanEmbeddedTime},
		{"lower-version-than-embedded", olderThanEmbeddedVer},
		{"missing-publishedAt", missingPublishedAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responseBody.Store(tc.raw)
			if err := e.RefreshWAFBundle(context.Background(), "owner"); !errors.Is(err, ErrWAFBundleRollback) {
				t.Fatalf("expected ErrWAFBundleRollback, got %v", err)
			}
			if st := e.WAFStatus(); st.Source != "embedded" || !st.Failed {
				t.Fatalf("expected embedded bundle preserved with failed=true, got %+v", st)
			}
		})
	}

	// Activate v10.
	responseBody.Store(v10)
	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("expected v10 refresh to succeed, got %v", err)
	}
	if st := e.WAFStatus(); st.Version != testBundleVersion("10") || st.Source != "cached" || st.Failed {
		t.Fatalf("unexpected v10 status: %+v", st)
	}

	// Re-refreshing the same version & publishedAt succeeds.
	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("expected identical bundle refresh to succeed, got %v", err)
	}

	// Reject bundles older than active v10 (both numeric version 9 < 10 and earlier timestamp).
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"lower-numeric-version-than-active", v9LowerNumeric},
		{"earlier-publishedAt-than-active", v11EarlierTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responseBody.Store(tc.raw)
			if err := e.RefreshWAFBundle(context.Background(), "owner"); !errors.Is(err, ErrWAFBundleRollback) {
				t.Fatalf("expected ErrWAFBundleRollback, got %v", err)
			}
			if st := e.WAFStatus(); st.Version != testBundleVersion("10") || st.Source != "cached" || !st.Failed {
				t.Fatalf("expected active v10 preserved, got %+v", st)
			}
		})
	}

	// Reject replayed older bundle in loadWAFBundle on disk reload.
	cachePath := filepath.Join(db.DataDir(), wafBundleCacheFile)
	if err := os.WriteFile(cachePath, v9LowerNumeric, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle("", []ed25519.PublicKey{pub}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.RefreshWAFBundle(context.Background(), "owner"); !errors.Is(err, ErrWAFBundleRollback) {
		t.Fatalf("expected loadWAFBundle via offline RefreshWAFBundle to reject rollback, got %v", err)
	}
	if st := e.WAFStatus(); st.Version != testBundleVersion("10") || !st.Failed {
		t.Fatalf("expected active v10 preserved on disk rollback, got %+v", st)
	}

	// Startup loadWAFBundle rejects a cached bundle older than embedded baseline.
	if err := os.WriteFile(cachePath, olderThanEmbeddedVer, 0600); err != nil {
		t.Fatal(err)
	}
	eFresh, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := eFresh.ConfigureWAFBundle("", []ed25519.PublicKey{pub}, nil); err != nil {
		t.Fatal(err)
	}
	if st := eFresh.WAFStatus(); st.Source != "embedded" || !st.Failed {
		t.Fatalf("expected startup loadWAFBundle to reject bundle older than embedded, got %+v", st)
	}
}

func TestWAFBundleCuratedRulesAndNewRemoteCategories(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SavePolicy("owner", "*", `{"wafProfile":"curated"}`); err != nil {
		t.Fatal(err)
	}

	// Scope "explicit" overrides wafCategories to only ["xss"]; global "*" uses default category inheritance.
	if err := db.SavePolicy("owner", "explicit", `{"wafCategories":["xss"]}`); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	bundle := WAFBundle{
		Schema:      1,
		Version:     testBundleVersion("20"),
		PublishedAt: testBundleTime(6 * time.Hour),
		Categories: []WAFCategory{
			{ID: "xss", Name: "Cross-Site Scripting"},
			{ID: "graphql", Name: "GraphQL Abuse"},
		},
		Rules: []WAFRule{
			{
				ID:          "remote-xss-rule",
				Category:    "xss",
				Description: "Remote XSS marker",
				Pattern:     `remote-xss-marker`,
				Targets:     []string{"query"},
				Paranoia:    1,
				Score:       5,
			},
			{
				ID:          "graphql-introspection",
				Category:    "graphql",
				Description: "Blocks GraphQL schema introspection",
				Pattern:     `__schema`,
				Targets:     []string{"query", "body"},
				Paranoia:    1,
				Score:       5,
			},
		},
	}
	signed, err := SignWAFBundle(bundle, priv)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}

	// Inspect global view: CuratedRules must match active bundle, and Effective.WAFCategories includes "graphql".
	view, err := e.Edit("owner", Input{Action: "inspect"})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.CuratedRules) != 2 {
		t.Fatalf("expected 2 curated rules from active bundle, got %d: %+v", len(view.CuratedRules), view.CuratedRules)
	}
	foundGraphQLRule := false
	for _, r := range view.CuratedRules {
		if r.ID == "graphql-introspection" {
			foundGraphQLRule = true
		}
	}
	if !foundGraphQLRule {
		t.Fatalf("expected View.CuratedRules to include graphql-introspection, got %+v", view.CuratedRules)
	}
	if !slicesContains(view.Effective.WAFCategories, "graphql") {
		t.Fatalf("expected Effective.WAFCategories to include new remote category 'graphql', got %v", view.Effective.WAFCategories)
	}

	// Default scope without explicit wafCategories evaluates rules in the new remote category.
	defaultPolicy := e.lookup("", "")
	matches, score := defaultPolicy.inspect("/graphql", "query=__schema", "")
	if score != 5 || len(matches) != 1 || matches[0].ID != "graphql-introspection" {
		t.Fatalf("expected default scope to evaluate new remote category rule, got score=%d matches=%+v", score, matches)
	}

	// Scope with explicit wafCategories=["xss"] preserves its override and does not evaluate "graphql".
	explicitPolicy := e.lookup("explicit", "")
	if _, score := explicitPolicy.inspect("/graphql", "query=__schema", ""); score != 0 {
		t.Fatalf("expected explicit wafCategories override to exclude new category, got score=%d", score)
	}
}

func TestWAFBundleDeleteCacheInvalidatesPolicyCache(t *testing.T) {
	db, err := state.Open(filepath.Join(t.TempDir(), "state"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SavePolicy("owner", "*", `{"wafProfile":"curated"}`); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignWAFBundle(testWAFBundle(testBundleVersion("30"), "cached-only-rule", `cached-only-marker`), priv)
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(db.DataDir(), wafBundleCacheFile)
	if err := os.WriteFile(cachePath, signed, 0600); err != nil {
		t.Fatal(err)
	}

	e, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureWAFBundle("", []ed25519.PublicKey{pub}, nil); err != nil {
		t.Fatal(err)
	}

	// Populate policy cache with the cached bundle.
	cachedPolicy := e.lookup("", "")
	if _, score := cachedPolicy.inspect("/", "q=cached-only-marker", ""); score != 5 {
		t.Fatalf("expected cached rule to match before cache deletion, got score=%d", score)
	}

	// Remove waf-rules.json and reload.
	if err := os.Remove(cachePath); err != nil {
		t.Fatal(err)
	}
	if err := e.RefreshWAFBundle(context.Background(), "owner"); err != nil {
		t.Fatalf("reload after deleting cache failed: %v", err)
	}
	if st := e.WAFStatus(); st.Source != "embedded" || st.Failed {
		t.Fatalf("expected embedded fallback after deleting cache, got %+v", st)
	}

	// Policy cache must be invalidated immediately so requests use the embedded baseline.
	embeddedPolicy := e.lookup("", "")
	if _, score := embeddedPolicy.inspect("/", "q=cached-only-marker", ""); score != 0 {
		t.Fatalf("expected deleted cached rule to stop matching immediately, got score=%d", score)
	}
	if _, score := embeddedPolicy.inspect("/", "q=<script>alert(1)</script>", ""); score == 0 {
		t.Fatal("expected embedded baseline rules to be active immediately after fallback")
	}
}

func slicesContains(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
