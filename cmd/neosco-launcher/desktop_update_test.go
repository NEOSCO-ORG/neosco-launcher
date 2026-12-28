package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

func TestDownloadDesktopUpdateVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("verified-desktop-installer")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	manifest := update.Manifest{
		Schema:  1,
		Version: "0.7.7",
		Commit:  strings.Repeat("c", 40),
		Artifacts: []update.Artifact{
			{
				OS:     "windowsdesktop",
				Arch:   "amd64",
				Path:   "neosco-launcher-0.7.7-windows-amd64-setup.exe",
				Size:   int64(len(payload)),
				SHA256: sha,
			},
		},
	}
	envBytes, err := update.SignEnvelope(manifest, priv)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/update.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(envBytes)
		case "/neosco-launcher-0.7.7-windows-amd64-setup.exe":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	dataDir := t.TempDir()
	var buf bytes.Buffer
	res, err := downloadDesktopUpdate(context.Background(), "0.7.6", server.URL+"/update.json", pub, server.Client().Transport, dataDir, "windows", "amd64", "0.7.7", sha, &buf)
	if err != nil {
		t.Fatalf("downloadDesktopUpdate failed: %v", err)
	}
	if res.Version != "0.7.7" || res.SHA256 != sha || !strings.HasSuffix(res.Path, ".exe") {
		t.Fatalf("unexpected download result: %+v", res)
	}
	if got, err := os.ReadFile(res.Path); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("staged file mismatch: %v", err)
	}
	var decoded desktopDownloadOutput
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil || decoded != res {
		t.Fatalf("unexpected JSON output: %q (%v)", buf.String(), err)
	}

	// Reject mismatched reviewed digest.
	if _, err := downloadDesktopUpdate(context.Background(), "0.7.6", server.URL+"/update.json", pub, server.Client().Transport, dataDir, "windows", "amd64", "0.7.7", strings.Repeat("0", 64), nil); err == nil {
		t.Fatal("expected mismatch error for wrong sha256")
	}
	// Reject non-newer version.
	if _, err := downloadDesktopUpdate(context.Background(), "0.7.7", server.URL+"/update.json", pub, server.Client().Transport, dataDir, "windows", "amd64", "0.7.7", sha, nil); err == nil {
		t.Fatal("expected error for non-newer version")
	}
	// Reject missing signing key.
	if _, err := downloadDesktopUpdate(context.Background(), "0.7.6", server.URL+"/update.json", nil, server.Client().Transport, dataDir, "windows", "amd64", "0.7.7", sha, nil); err == nil {
		t.Fatal("expected error for missing signing key")
	}
}
