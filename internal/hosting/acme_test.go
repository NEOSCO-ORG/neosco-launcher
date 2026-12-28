package hosting

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestAutomaticCertificate(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(t.TempDir(), "acme")
	for _, name := range []string{"", "localhost", "127.0.0.1", "*.example.test", "-invalid.example.test", "example.test:443"} {
		if _, err := AutomaticCertificate(dir, name, "", "", "yes"); err == nil {
			t.Fatal("invalid name accepted", name)
		}
	}
	for _, option := range [][2]string{{"http://example.test", "yes"}, {"https://example.test", ""}, {"https://user@example.test", "yes"}} {
		if _, err := AutomaticCertificate(dir, "example.test", option[0], "", option[1]); err == nil {
			t.Fatal("invalid CA config accepted")
		}
	}
	var requests atomic.Int32
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "offline", http.StatusForbidden)
	}))
	defer authority.Close()
	const name = "service.example.test"
	cert, err := AutomaticCertificate(dir, name+",missing.example.test", authority.URL, "", "yes")
	check(err)
	cert.automatic.manager.Client.HTTPClient = authority.Client()
	if cert.Status().Pending != 2 || cert.Status().Expires != nil {
		t.Fatal("unissued certificate status")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(123), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), DNSNames: []string{name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check(err)
	raw, err := x509.MarshalECPrivateKey(key)
	check(err)
	payload := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	check(cert.automatic.manager.Cache.Put(t.Context(), name, payload))
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = cert.Config()
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(der)
	check(err)
	roots.AddCert(leaf)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name})
	check(err)
	conn.Close()
	if cert.Status().Pending != 1 || cert.Status().Expires == nil || cert.Status().ReloadFailed {
		t.Fatal("cached certificate status")
	}
	for _, sni := range []string{"", "other.example.test"} {
		if _, err = cert.Config().GetCertificate(&tls.ClientHelloInfo{ServerName: sni}); err == nil {
			t.Fatal("unapproved name")
		}
	}
	if _, err = cert.Config().GetCertificate(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{acme.ALPNProto}}); err == nil {
		t.Fatal("ordinary certificate used as challenge")
	}
	if requests.Load() != 0 {
		t.Fatal("unexpected issuance request")
	}
	if _, err = cert.Config().GetCertificate(&tls.ClientHelloInfo{ServerName: "missing.example.test"}); err == nil || requests.Load() == 0 || !cert.Status().ReloadFailed {
		t.Fatal("authority failure not detected")
	}
	redirect := cert.Redirect("127.0.0.1:8080", "127.0.0.1:8443")
	w := httptest.NewRecorder()
	redirect.ServeHTTP(w, httptest.NewRequest("GET", "http://"+name+"/path?ref=ok", nil))
	if w.Code != 308 || w.Header().Get("Location") != "https://"+name+":8443/path?ref=ok" {
		t.Fatal("incorrect ACME redirect")
	}
	w = httptest.NewRecorder()
	redirect.ServeHTTP(w, httptest.NewRequest("GET", "http://other.example.test/path", nil))
	if w.Code != 404 {
		t.Fatal("unapproved redirect")
	}
}

func makeTestECDSACertPEM(t testing.TB, dnsName string, serial int64, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{dnsName},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
}

func makeTestRSACertPEM(t testing.TB, dnsName string, serial int64, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{dnsName},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw := x509.MarshalPKCS1PrivateKey(key)
	return append(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
}

func ecdsaClientHello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        name,
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		SupportedVersions: []uint16{tls.VersionTLS13},
	}
}

func rsaClientHello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        name,
		CipherSuites:      []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		SupportedVersions: []uint16{tls.VersionTLS12},
	}
}

func TestAutomaticGetCertificateFastPathAndInterleavedKeyTypes(t *testing.T) {
	const name = "service.example.test"
	dir := filepath.Join(t.TempDir(), "acme")
	cert, err := AutomaticCertificate(dir, name, "https://acme.example.test/directory", "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	ecdsaExpiry := now.Add(90 * 24 * time.Hour)
	rsaExpiry := now.Add(80 * 24 * time.Hour)
	ecdsaPEM := makeTestECDSACertPEM(t, name, 101, now.Add(-time.Hour), ecdsaExpiry)
	rsaPEM := makeTestRSACertPEM(t, name, 102, now.Add(-time.Hour), rsaExpiry)
	if err := cert.automatic.manager.Cache.Put(t.Context(), name, ecdsaPEM); err != nil {
		t.Fatal(err)
	}
	if err := cert.automatic.manager.Cache.Put(t.Context(), name+"+rsa", rsaPEM); err != nil {
		t.Fatal(err)
	}

	cfg := cert.Config()
	ecdsaPair, err := cfg.GetCertificate(ecdsaClientHello(name))
	if err != nil {
		t.Fatalf("initial ECDSA handshake failed: %v", err)
	}
	if ecdsaPair.Leaf == nil {
		t.Fatal("expected autocert to populate ECDSA pair.Leaf")
	}
	rsaPair, err := cfg.GetCertificate(rsaClientHello(name))
	if err != nil {
		t.Fatalf("initial RSA handshake failed: %v", err)
	}
	if rsaPair.Leaf == nil {
		t.Fatal("expected autocert to populate RSA pair.Leaf")
	}
	if _, ok := rsaPair.Leaf.PublicKey.(*rsa.PublicKey); !ok {
		t.Fatalf("expected RSA leaf, got %T", rsaPair.Leaf.PublicKey)
	}

	// Hold c.mu.RLock() while invoking interleaved ECDSA and RSA handshakes.
	// If either handshake attempted to acquire c.mu.Lock(), this would deadlock.
	cert.mu.RLock()
	done := make(chan error, 1)
	go func() {
		for i := range 8 {
			var (
				got *tls.Certificate
				err error
			)
			if i%2 == 0 {
				got, err = cfg.GetCertificate(ecdsaClientHello(name))
				if err == nil && got.Leaf != ecdsaPair.Leaf {
					err = errCertificate
				}
			} else {
				got, err = cfg.GetCertificate(rsaClientHello(name))
				if err == nil && got.Leaf != rsaPair.Leaf {
					err = errCertificate
				}
			}
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		cert.mu.RUnlock()
		if err != nil {
			t.Fatalf("interleaved fast-path handshake failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		cert.mu.RUnlock()
		t.Fatal("interleaved ECDSA/RSA fast path blocked waiting for c.mu.Lock()")
	}

	status := cert.Status()
	if status.Pending != 0 || status.ReloadFailed || status.Expires == nil || !status.Expires.Equal(rsaExpiry) {
		t.Fatalf("unexpected status after ECDSA+RSA verification: %+v (want expiry %v)", status, rsaExpiry)
	}
}

func TestAutomaticGetCertificateExpiredAndRenewal(t *testing.T) {
	const name = "renew.example.test"
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline", http.StatusForbidden)
	}))
	defer authority.Close()

	dir := filepath.Join(t.TempDir(), "acme")
	cert, err := AutomaticCertificate(dir, name, authority.URL, "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	cert.automatic.manager.Client.HTTPClient = authority.Client()

	now := time.Now().Truncate(time.Second)
	initialExpiry := now.Add(60 * 24 * time.Hour)
	if err := cert.automatic.manager.Cache.Put(t.Context(), name, makeTestECDSACertPEM(t, name, 201, now.Add(-time.Hour), initialExpiry)); err != nil {
		t.Fatal(err)
	}
	cfg := cert.Config()
	firstPair, err := cfg.GetCertificate(ecdsaClientHello(name))
	if err != nil {
		t.Fatalf("initial handshake failed: %v", err)
	}
	// Expire the already-verified cached leaf in place to confirm valid(leaf) rejects it
	// immediately even though its pointer is in a.verified[name].
	firstPair.Leaf.NotAfter = now.Add(-time.Second)
	if _, err := cfg.GetCertificate(ecdsaClientHello(name)); err != errCertificate {
		t.Fatalf("expected errCertificate for expired previously-verified leaf, got %v", err)
	}
	if !cert.Status().ReloadFailed {
		t.Fatal("expected ReloadFailed=true after previously-verified leaf expired")
	}

	// Replace cache with a renewed valid certificate (new leaf pointer) and fresh manager state
	// to verify recovery clears failures and updates expiry.
	renewedExpiry := now.Add(90 * 24 * time.Hour)
	renewedPEM := makeTestECDSACertPEM(t, name, 203, now.Add(-time.Hour), renewedExpiry)
	if err := cert.automatic.manager.Cache.Put(t.Context(), name, renewedPEM); err != nil {
		t.Fatal(err)
	}
	reloaded, err := AutomaticCertificate(dir, name, authority.URL, "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	cert.automatic.manager = reloaded.automatic.manager
	cert.automatic.manager.Client.HTTPClient = authority.Client()

	renewedPair, err := cfg.GetCertificate(ecdsaClientHello(name))
	if err != nil {
		t.Fatalf("renewed handshake failed: %v", err)
	}
	if renewedPair.Leaf == firstPair.Leaf {
		t.Fatal("expected renewed certificate to have a new leaf pointer")
	}
	status := cert.Status()
	if status.ReloadFailed || status.Pending != 0 || status.Expires == nil || !status.Expires.Equal(renewedExpiry) {
		t.Fatalf("unexpected status after renewal: %+v (want expiry %v)", status, renewedExpiry)
	}
}

func TestAutomaticGetCertificateHostnameMismatch(t *testing.T) {
	const name = "expected.example.test"
	dir := filepath.Join(t.TempDir(), "acme")
	cert, err := AutomaticCertificate(dir, name, "https://acme.example.test/directory", "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	wrongPEM := makeTestECDSACertPEM(t, "wrong.example.test", 301, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	if err := cert.automatic.manager.Cache.Put(t.Context(), name, wrongPEM); err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Config().GetCertificate(ecdsaClientHello(name)); err != errCertificate {
		t.Fatalf("expected errCertificate for mismatched hostname, got %v", err)
	}
	if !cert.Status().ReloadFailed {
		t.Fatal("expected ReloadFailed=true after hostname mismatch")
	}
}

func TestAutomaticGetCertificateConcurrentRace(t *testing.T) {
	const name = "concurrent.example.test"
	dir := filepath.Join(t.TempDir(), "acme")
	cert, err := AutomaticCertificate(dir, name, "https://acme.example.test/directory", "", "yes")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	expiry := now.Add(90 * 24 * time.Hour)
	if err := cert.automatic.manager.Cache.Put(t.Context(), name, makeTestECDSACertPEM(t, name, 401, now.Add(-time.Hour), expiry)); err != nil {
		t.Fatal(err)
	}
	if err := cert.automatic.manager.Cache.Put(t.Context(), name+"+rsa", makeTestRSACertPEM(t, name, 402, now.Add(-time.Hour), expiry)); err != nil {
		t.Fatal(err)
	}
	cfg := cert.Config()

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 200 {
				var err error
				if (id+j)%2 == 0 {
					_, err = cfg.GetCertificate(ecdsaClientHello(name))
				} else {
					_, err = cfg.GetCertificate(rsaClientHello(name))
				}
				if err != nil {
					errs <- err
					return
				}
				if j%10 == 0 {
					st := cert.Status()
					if !st.Automatic || st.ReloadFailed {
						errs <- errCertificate
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent handshake/status failed: %v", err)
	}
}

func BenchmarkAutomaticGetCertificate(b *testing.B) {
	const name = "service.example.test"
	dir := filepath.Join(b.TempDir(), "acme")
	cert, err := AutomaticCertificate(dir, name, "https://acme.example.test/directory", "", "yes")
	if err != nil {
		b.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(123),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{name},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		b.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		b.Fatal(err)
	}
	payload := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := cert.automatic.manager.Cache.Put(b.Context(), name, payload); err != nil {
		b.Fatal(err)
	}
	cfg := cert.Config()
	hello := &tls.ClientHelloInfo{
		ServerName:        name,
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		SupportedVersions: []uint16{tls.VersionTLS13},
	}
	if _, err := cfg.GetCertificate(hello); err != nil {
		b.Fatal(err)
	}
	b.Run("Sequential", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if _, err := cfg.GetCertificate(hello); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, err := cfg.GetCertificate(hello); err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}
