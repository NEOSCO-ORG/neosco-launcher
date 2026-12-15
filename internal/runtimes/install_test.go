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
	testInstallDigest(t, t.TempDir())
}

func TestInstallDigestAliasedDataDir(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "Data")
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	// Windows discovery restores the stored casing of each path segment.
	alias := filepath.Join(root, "data")
	if runtime.GOOS != "windows" {
		alias = filepath.Join(root, "link")
		if err := os.Symlink(real, alias); err != nil {
			t.Fatal(err)
		}
	}
	testInstallDigest(t, alias)
}

func testInstallDigest(t *testing.T, dir string) {
	t.Helper()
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
	canonical, err := filepath.EvalSymlinks(item.Path)
	if err != nil {
		t.Fatal(err)
	}
	inventory := Discover(dir)
	index := slices.IndexFunc(inventory, func(r Runtime) bool { return r.Path == canonical })
	if index < 0 {
		t.Fatalf("installed executable %q missing after rescan", canonical)
	}
	rescanned := inventory[index]
	if rescanned.Version != "24.1.0" {
		t.Fatalf("rescanned version = %q, want 24.1.0", rescanned.Version)
	}
	if rescanned != item {
		t.Fatalf("install returned %+v, rescan returned %+v", item, rescanned)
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
	for name, version := range map[string]string{"node": "24", "java": "21", "corretto": "25"} {
		t.Run(name, func(t *testing.T) {
			pkg, err := Resolve(t.Context(), nil, name, version)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if name == "node" {
				version = pkg.Version
			}
			item, err := Install(t.Context(), nil, dir, name, version, pkg.Digest)
			if err != nil {
				t.Fatal(err)
			}
			if item.Name != pkg.Name || item.Version == "" || (name == "corretto" && item.Provider != "corretto") {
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

func TestResolveNodeMajor(t *testing.T) {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		t.Skip("unsupported architecture")
	}
	osName, ext := runtime.GOOS, ".tar.gz"
	if osName == "windows" {
		osName, ext = "win", ".zip"
	}
	suffix := "-" + osName + "-" + arch + ext
	sum := strings.Repeat("a", 64)
	fake := fixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://nodejs.org/dist/latest-v24.x/SHASUMS256.txt" {
			t.Fatal("unexpected URL", r.URL)
		}
		data := sum + "  node-v25.0.1" + suffix + "\n" + sum + "  node-v24.1.0-rc.1" + suffix + "\n" + sum + "  node-v24.10.2" + suffix + "\n"
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})
	pkg, err := Resolve(t.Context(), fake, "node", "24")
	if err != nil || pkg.Version != "24.10.2" || pkg.URL != "https://nodejs.org/dist/v24.10.2/node-v24.10.2"+suffix || pkg.Digest != sum {
		t.Fatal(pkg, err)
	}
	if _, err = Install(t.Context(), fake, t.TempDir(), "node", "24", sum); err != ErrDistribution {
		t.Fatal("floating install accepted")
	}
}

func TestCorrettoPinnedWindowsArchive(t *testing.T) {
	sum := strings.Repeat("b", 64)
	const alias = "amazon-corretto-25-x64-windows-jdk.zip"
	const path = "/downloads/resources/25.0.5.1.2/amazon-corretto-25.0.5.1.2-windows-x64-jdk.zip"
	location := path
	fake := fixture(func(r *http.Request) (*http.Response, error) {
		res := &http.Response{StatusCode: 200, Request: r, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(sum))}
		switch r.Method + " " + r.URL.String() {
		case "HEAD https://corretto.aws/downloads/latest/" + alias:
			res.StatusCode = 302
			res.Header.Set("Location", location)
		case "GET https://corretto.aws/downloads/latest_sha256/" + alias:
		default:
			t.Fatal("unexpected download", r.URL)
		}
		return res, nil
	})
	resolve := func() (Package, error) { return resolveCorretto(t.Context(), fake, "25", "windows", "x64") }
	pkg, err := resolve()
	if err != nil || pkg.Name != "java" || pkg.Version != "25.0.5.1+2" || pkg.Digest != sum || pkg.URL != correttoHost+path {
		t.Fatal(pkg, err)
	}
	location = strings.ReplaceAll(path, "25.0.5.1.2", "25.0.5.0.10")
	if plain, err := resolve(); err != nil || plain.Version != "25.0.5+10" {
		t.Fatal("zero patch", plain, err)
	}
	for _, location = range []string{"https://other.example" + path, path + "?x=1", strings.ReplaceAll(path, "25.", "21."), strings.ReplaceAll(path, "x64", "arm64")} {
		if _, err := resolve(); err != ErrDistribution {
			t.Fatal("unexpected redirect accepted", location)
		}
	}
	location = path
	sum = strings.Repeat("c", 32)
	if _, err := resolve(); err != ErrDistribution {
		t.Fatal("short digest accepted")
	}
}
