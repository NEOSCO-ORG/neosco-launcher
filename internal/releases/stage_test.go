package releases

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifiedExtraction(t *testing.T) {
	for _, kind := range []string{"zip", "tar.gz"} {
		for _, scenario := range []string{"valid", "bad digest", "traversal", "link", "duplicate", "oversize", "too many", "bad size"} {
			t.Run(kind+"/"+scenario, func(t *testing.T) {
				var buf bytes.Buffer
				filename := "assets/page.html"
				if scenario == "traversal" {
					filename = "../outside"
				}
				repeats := 1
				if scenario == "duplicate" || scenario == "too many" {
					repeats = 2
				}
				if kind == "zip" {
					z := zip.NewWriter(&buf)
					for i := 0; i < repeats; i++ {
						header := &zip.FileHeader{Name: filename}
						if scenario == "link" {
							header.SetMode(os.ModeSymlink | 0777)
						}
						f, err := z.CreateHeader(header)
						if err != nil {
							t.Fatal(err)
						}
						f.Write([]byte("hello"))
					}
					if err := z.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					gz := gzip.NewWriter(&buf)
					tr := tar.NewWriter(gz)
					for i := 0; i < repeats; i++ {
						header := &tar.Header{Name: filename, Mode: 0644, Size: 5, Typeflag: tar.TypeReg}
						if scenario == "link" {
							header.Typeflag = tar.TypeSymlink
							header.Size = 0
							header.Linkname = "../outside"
						}
						if err := tr.WriteHeader(header); err != nil {
							t.Fatal(err)
						}
						if scenario != "link" {
							tr.Write([]byte("hello"))
						}
					}
					if err := errors.Join(tr.Close(), gz.Close()); err != nil {
						t.Fatal(err)
					}
				}
				token := rand.Text()
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != "/api/v1/repositories/example/download/objects/site."+kind {
						t.Error("incorrect download request")
					}
					w.Write(buf.Bytes())
				}))
				defer srv.Close()
				client, err := New(srv.URL, token, srv.Client().Transport)
				if err != nil {
					t.Fatal(err)
				}
				a := Artifact{Size: int64(buf.Len()), Path: "objects/site." + kind, SHA: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))}
				limits := DefaultLimits
				switch scenario {
				case "bad digest":
					a.SHA = strings.Repeat("0", 64)
				case "oversize":
					limits.Expanded = 4
				case "too many":
					limits.Files = 1
				case "bad size":
					a.Size++
				}
				parent := t.TempDir()
				dir, err := client.Stage(t.Context(), parent, "example", a, limits)
				if scenario == "valid" {
					if err != nil {
						t.Fatal(err)
					}
					data, err := os.ReadFile(filepath.Join(dir, filename))
					if err != nil || string(data) != "hello" {
						t.Fatal("bad contents")
					}
				} else {
					if err == nil {
						t.Fatal("accepted invalid release")
					}
					entries, err := os.ReadDir(parent)
					if err != nil || len(entries) != 0 {
						t.Fatal("unexpected files left behind")
					}
				}
			})
		}
	}
}
