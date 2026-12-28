package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

func TestSignArtifacts(t *testing.T) {
	dir := t.TempDir()
	key, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	run := func() error { return sign(dir, "1.0.0", strings.Repeat("a", 40), encode(key), encode(priv)) }
	if run() == nil {
		t.Fatal("signed incomplete set")
	}
	for _, suffix := range []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64", "windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(dir, "neosco-launcher-"+suffix), []byte(suffix), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Missing desktop installers must fail signing.
	if run() == nil {
		t.Fatal("signed without desktop installers")
	}
	for _, name := range []string{"neosco-launcher-1.0.0-windows-amd64-setup.exe", "neosco-launcher-1.0.0-macos-universal.dmg"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "update.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := update.ParseEnvelope(data, key)
	if err != nil || len(m.Artifacts) != 7 {
		t.Fatal(m, err)
	}
	for _, a := range m.Artifacts {
		if err := update.VerifyFile(filepath.Join(dir, a.Path), a.Size, a.SHA256); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		goos, goarch, want string
	}{
		{"windows", "amd64", "neosco-launcher-1.0.0-windows-amd64-setup.exe"},
		{"darwin", "amd64", "neosco-launcher-1.0.0-macos-universal.dmg"},
		{"darwin", "arm64", "neosco-launcher-1.0.0-macos-universal.dmg"},
	} {
		a, err := update.SelectDesktopArtifact(m, tc.goos, tc.goarch)
		if err != nil || a.Path != tc.want {
			t.Fatalf("SelectDesktopArtifact(%s, %s) = %v, %v", tc.goos, tc.goarch, a, err)
		}
	}
	key, _, err = ed25519.GenerateKey(rand.Reader)
	if err != nil || run() == nil {
		t.Fatal("signed with mismatched key pair", err)
	}
}
