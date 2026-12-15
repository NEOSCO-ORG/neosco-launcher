package releases

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDirectCatalog(t *testing.T) {
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	file, err := z.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(file, "site")
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	token := rand.Text()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/catalog-base/catalog.json":
			fmt.Fprint(w, `{"schemaVersion":1,"channels":["stable"]}`)
		case "/catalog-base/stable/index.json":
			fmt.Fprintf(w, `{"schemaVersion":1,"channel":"stable","sequence":1,"generatedAt":"2026-01-01T00:00:00Z","artifacts":[{"kind":"static","component":"site","os":"*","arch":"*","version":"1.0.0","size":%d,"sha256":"%x","path":"files/site.zip"}]}`, archive.Len(), sha256.Sum256(archive.Bytes()))
		case "/catalog-base/files/site.zip":
			w.Write(archive.Bytes())
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	client, err := Open(srv.URL+"/catalog-base", token, "direct", srv.Client().Transport)
	if err != nil {
		t.Fatal(err)
	}
	catalogs, err := client.Discover(t.Context())
	if err != nil || len(catalogs) != 1 || catalogs[0].Repo != "direct" {
		t.Fatal(catalogs, err)
	}
	if _, err = client.Read(t.Context(), "other", "stable"); err != ErrAccess {
		t.Fatal(err)
	}
	idx, err := client.Read(t.Context(), "direct", "stable")
	if err != nil || len(idx.Artifacts) != 1 {
		t.Fatal(err)
	}
	dir, err := client.Stage(t.Context(), t.TempDir(), "direct", idx.Artifacts[0], DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "index.html")); err != nil || string(b) != "site" {
		t.Fatal(err)
	}
}
