package hosting

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCertificateSwap(t *testing.T) {
	dir := t.TempDir()
	roots := x509.NewCertPool()
	issue := func(serial int64) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		for file, block := range map[string]*pem.Block{"chain.pem": {Type: "CERTIFICATE", Bytes: raw}, "private.key": {Type: "PRIVATE KEY", Bytes: key}} {
			if err = os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(block), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := LoadCertificate(dir); err == nil {
		t.Fatal("accepted missing pair")
	}
	issue(1)
	cert, err := LoadCertificate(dir)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{TLSConfig: cert.Config(), Handler: http.NotFoundHandler()}
	go srv.ServeTLS(listener, "", "")
	defer srv.Close()
	check := func(serial int64) {
		conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: roots})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != serial {
			t.Fatal("wrong certificate")
		}
	}
	check(1)
	if err = os.WriteFile(filepath.Join(dir, "private.key"), []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if cert.reload() == nil || !cert.Status().ReloadFailed {
		t.Fatal("accepted broken key")
	}
	check(1)
	issue(2)
	if err = cert.reload(); err != nil || cert.Status().ReloadFailed || !cert.Status().Expiring {
		t.Fatal("status failed", err)
	}
	check(2)
}
func TestRedirect(t *testing.T) {
	handler := Redirect("example.test", "example.test:8443")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/a/b?c=1", nil))
	if w.Code != 308 || w.Header().Get("Location") != "https://example.test:8443/a/b?c=1" {
		t.Fatal("invalid redirect")
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "http://unrelated.invalid/a", nil))
	if w.Code != 404 {
		t.Fatal("unexpected redirect")
	}
}
