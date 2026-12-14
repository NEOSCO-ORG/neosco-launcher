package runtimes

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type fixture func(*http.Request) (*http.Response, error)

func (f fixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestInstallDigest(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		z := zip.NewWriter(&buf)
		f, err := z.Create("package/node.exe")
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(f, "fixture")
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		gz := gzip.NewWriter(&buf)
		tarball := tar.NewWriter(gz)
		if err := tarball.WriteHeader(&tar.Header{Name: "package/bin/node", Mode: 0755, Size: 7}); err != nil {
			t.Fatal(err)
		}
		io.WriteString(tarball, "fixture")
		if err := tarball.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	downloads := 0
	fake := fixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "nodejs.org" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected request")
		}
		body := buf.String()
		if strings.HasSuffix(r.URL.Path, "SHASUMS256.txt") {
			osName := runtime.GOOS
			ext := ".tar.gz"
			if osName == "windows" {
				osName = "win"
				ext = ".zip"
			}
			arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
			body = digest + "  node-v24.1.0-" + osName + "-" + arch + ext + "\n"
		} else {
			downloads++
			if downloads == 1 {
				body += "changed"
			}
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	install := func(digest string, want error) Runtime {
		t.Helper()
		got, err := Install(t.Context(), fake, dir, "node", "24.1.0", digest)
		if !errors.Is(err, want) {
			t.Fatal(err, want)
		}
		return got
	}
	install(strings.Repeat("a", 64), releases.ErrIntegrity)
	if downloads != 0 {
		t.Fatal("wrong approval downloaded")
	}
	install(digest, releases.ErrIntegrity)
	item := install(digest, nil)
	if content, err := os.ReadFile(item.Path); err != nil || string(content) != "fixture" {
		t.Fatal("failed to install")
	}
	install(digest, ErrInstalled)
	files, err := os.ReadDir(filepath.Join(dir, "runtimes"))
	if err != nil || len(files) != 1 {
		t.Fatal("staging files remaining")
	}
}
func TestLiveInstall(t *testing.T) {
	if os.Getenv("NEOSCO_TEST_RUNTIMES") != "1" {
		t.Skip("requires public distribution access")
	}
	for name, version := range map[string]string{"node": "24.11.1", "java": "21"} {
		t.Run(name, func(t *testing.T) {
			pkg, err := Resolve(t.Context(), nil, name, version)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			item, err := Install(t.Context(), nil, dir, name, version, pkg.Digest)
			if err != nil {
				t.Fatal(err)
			}
			if item.Name != name || item.Version == "" {
				t.Fatal("runtime metadata")
			}
			if !slices.ContainsFunc(Discover(dir), func(i Runtime) bool { return i.Path == item.Path }) {
				t.Fatal("managed runtime not visible")
			}
			cmd := exec.CommandContext(t.Context(), item.Path, "-version")
			if name == "node" {
				cmd.Args[1] = "--version"
			}
			cmd.Env = []string{"HOME=" + dir, "SystemRoot=" + os.Getenv("SystemRoot")}
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(output), item.Version) {
				t.Fatal("version check failed", err)
			}
			t.Log(item.Name, item.Version)
		})
	}
}
