package hosting

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
