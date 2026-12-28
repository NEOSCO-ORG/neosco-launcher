// Command release signs the existing update envelope from completed release assets.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/update"
)

func sign(dir, version, commit, public, encoded string) error {
	key, err := update.ParsePublicKey(public)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return update.ErrKey
	}
	private := ed25519.PrivateKey(raw)
	if !private.Public().(ed25519.PublicKey).Equal(key) {
		return update.ErrKey
	}
	m := update.Manifest{Schema: 1, Version: version, Commit: commit, PublishedAt: time.Now().UTC().Format(time.RFC3339)}
	entries := []struct{ os, arch, name string }{
		{"linux", "amd64", "neosco-launcher-linux-amd64"},
		{"linux", "arm64", "neosco-launcher-linux-arm64"},
		{"darwin", "amd64", "neosco-launcher-darwin-amd64"},
		{"darwin", "arm64", "neosco-launcher-darwin-arm64"},
		{"windows", "amd64", "neosco-launcher-windows-amd64.exe"},
		{"windowsdesktop", "amd64", "neosco-launcher-" + version + "-windows-amd64-setup.exe"},
		{"darwindesktop", "universal", "neosco-launcher-" + version + "-macos-universal.dmg"},
	}
	for _, entry := range entries {
		file, err := os.Open(filepath.Join(dir, entry.name))
		if err != nil {
			return err
		}
		h := sha256.New()
		size, err := io.Copy(h, file)
		if err = errors.Join(err, file.Close()); err != nil {
			return err
		}
		m.Artifacts = append(m.Artifacts, update.Artifact{OS: entry.os, Arch: entry.arch, Path: entry.name, Size: size, SHA256: hex.EncodeToString(h.Sum(nil))})
	}
	data, err := update.SignEnvelope(m, private)
	if err != nil {
		return err
	}
	if _, err = update.ParseEnvelope(data, key); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "update.json"), data, 0644)
}

func main() {
	dir := flag.String("dir", "dist", "verified release assets directory")
	flag.Parse()
	if err := sign(*dir, os.Getenv("VERSION"), os.Getenv("COMMIT"), os.Getenv("UPDATE_PUBLIC_KEY"), os.Getenv("UPDATE_SIGNING_KEY")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
