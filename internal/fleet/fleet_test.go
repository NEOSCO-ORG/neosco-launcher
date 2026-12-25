package fleet

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateURLAndCA(t *testing.T) {
	valid := map[string]string{
		"https://spoke.example.test":       "https://spoke.example.test",
		"https://spoke.example.test:8443/": "https://spoke.example.test:8443",
		" http://127.0.0.1:9000/ ":         "http://127.0.0.1:9000",
	}
	for input, want := range valid {
		allow := strings.HasPrefix(strings.TrimSpace(input), "http://")
		got, err := ValidateURL(input, allow)
		if err != nil || got != want {
			t.Fatalf("validate %q: %q %v", input, got, err)
		}
	}
	for _, input := range []string{
		"", "ftp://spoke.example.test", "http://spoke.example.test", "https://user:pass@spoke.example.test",
		"https://spoke.example.test/?x=1", "https://spoke.example.test/#frag", "https://spoke.example.test/neosco-launcher/",
		"https:///missing", "https://spoke.example.test/a\\b",
	} {
		if _, err := ValidateURL(input, false); !errors.Is(err, ErrURL) {
			t.Fatalf("invalid URL accepted %q: %v", input, err)
		}
	}
	if err := ValidateCA(""); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCA("not a certificate"); !errors.Is(err, ErrCA) {
		t.Fatal("invalid CA accepted")
	}
	if err := ValidateCA(strings.Repeat("A", 65<<10)); !errors.Is(err, ErrCA) {
		t.Fatal("oversized CA accepted")
	}
}

func testCertificate(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestClientStatusAndCustomCA(t *testing.T) {
	var certPEM, keyPEM []byte
	var server *httptest.Server
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != API+"node-status" || r.Header.Get(HeaderKey) != "secret-token" || r.Header.Get(HeaderActor) != "owner" || r.Header.Get(HeaderDepth) != "1" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"version":"0.9.0","schema":42,"health":"ready","environments":2,"applications":3,"running":2,"checkedAt":123}`))
	}))
	certPEM, keyPEM = testCertificate(t)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.StartTLS()
	defer server.Close()
	// Unstarted certificate is always localhost; use the provided cert.
	client, err := NewClient(server.URL, "secret-token", "owner", nil, string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.Status(context.Background())
	if err != nil || status.Version != "0.9.0" || status.Environments != 2 || status.Running != 2 || status.Health != "ready" {
		t.Fatal("status", status, err)
	}
	if _, err = client.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	bad, err := NewClient(server.URL, "wrong-token", "owner", nil, string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bad.Status(context.Background()); !errors.As(err, new(StatusError)) || !strings.Contains(StatusErrorMessage(err), "rejected") {
		t.Fatal("bad credential", err)
	}
	redirect := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://other.invalid/")
		w.WriteHeader(302)
	}))
	redirect.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	redirect.StartTLS()
	defer redirect.Close()
	redirClient, err := NewClient(redirect.URL, "secret-token", "owner", nil, string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = redirClient.Status(context.Background()); !strings.Contains(StatusErrorMessage(err), "redirects are disabled") {
		t.Fatal("redirect not rejected", err)
	}
	if _, err = client.Request(context.Background(), "GET", "fleet/spokes", nil); err == nil {
		t.Fatal("fleet path allowed through client")
	}
}

func TestNewHTTPClientCAErrors(t *testing.T) {
	if _, err := NewHTTPClient(http.DefaultTransport, "bad-ca"); !errors.Is(err, ErrCA) {
		t.Fatal(err)
	}
	if _, err := NewHTTPClient(customTransport{}, "synthetic"); err == nil {
		t.Fatal("custom transport with CA accepted")
	}
}

func TestNewTransportSinglePass(t *testing.T) {
	certPEM, _ := testCertificate(t)
	rt, err := NewTransport(nil, string(certPEM))
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", rt)
	}
	if tr == defaultFleetTransport {
		t.Fatal("custom-CA transport must not alias defaultFleetTransport")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.RootCAs == nil {
		t.Fatalf("unexpected TLSClientConfig: %+v", tr.TLSClientConfig)
	}
	if !tr.DisableCompression || tr.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("unexpected transport settings: DisableCompression=%v ResponseHeaderTimeout=%v", tr.DisableCompression, tr.ResponseHeaderTimeout)
	}
	// Standard-CA spokes with nil base share defaultFleetTransport.
	defRT, err := NewTransport(nil, "")
	if err != nil || defRT != defaultFleetTransport {
		t.Fatalf("expected defaultFleetTransport for empty CA, got %v %v", defRT, err)
	}
	// Validation errors: oversized, NUL byte, invalid PEM, non-*http.Transport base.
	if _, err := NewTransport(nil, strings.Repeat("A", 65<<10)); !errors.Is(err, ErrCA) {
		t.Fatalf("oversized CA: %v", err)
	}
	if _, err := NewTransport(nil, string(certPEM)+"\x00"); !errors.Is(err, ErrCA) {
		t.Fatalf("NUL byte in CA: %v", err)
	}
	if _, err := NewTransport(nil, "not-a-cert"); !errors.Is(err, ErrCA) {
		t.Fatalf("invalid PEM: %v", err)
	}
	if _, err := NewTransport(customTransport{}, string(certPEM)); !errors.Is(err, ErrCA) {
		t.Fatalf("custom RoundTripper base: %v", err)
	}
}

type customTransport struct{}

func (customTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}
