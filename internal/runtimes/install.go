package runtimes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/NEOSCO-ORG/neosco-launcher/internal/capacity"
	"github.com/NEOSCO-ORG/neosco-launcher/internal/releases"
)

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	URL     string `json:"url"`
	Digest  string `json:"digest"`
}

var ErrDistribution = errors.New("check the selected distribution, platform, version and network access")
var ErrStorage = errors.New("check runtime directory permissions and available space")
var ErrInstalled = errors.New("this runtime is already installed")
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var nodeRelease = regexp.MustCompile(`^[1-9][0-9]{0,2}\.[0-9]{1,3}\.[0-9]{1,3}$`)
var major = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

func fetch(ctx context.Context, transport http.RoundTripper, link string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", link, nil)
	if err != nil {
		return nil, ErrDistribution
	}
	req.Header.Set("Accept-Encoding", "identity")
	client := http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, prior []*http.Request) error {
		if len(prior) != 1 || prior[0].URL.Host != "github.com" || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Host != "release-assets.githubusercontent.com" {
			return ErrDistribution
		}
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrDistribution
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, ErrDistribution
	}
	return res.Body, nil
}
func Resolve(ctx context.Context, transport http.RoundTripper, name, version string) (Package, error) {
	var pkg Package
	osName := runtime.GOOS
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		return pkg, ErrDistribution
	}
	switch name {
	case "corretto":
		return resolveCorretto(ctx, transport, version, osName, arch)
	case "node":
		latest := major.MatchString(version)
		if !latest && !nodeRelease.MatchString(version) {
			return pkg, ErrDistribution
		}
		ext := ".tar.gz"
		if osName == "windows" {
			osName = "win"
			ext = ".zip"
		}
		base := "https://nodejs.org/dist/v" + version + "/"
		if latest {
			base = "https://nodejs.org/dist/latest-v" + version + ".x/"
		}
		suffix := "-" + osName + "-" + arch + ext
		f, err := fetch(ctx, transport, base+"SHASUMS256.txt")
		if err != nil {
			return pkg, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return pkg, ErrDistribution
		}
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Fields(line)
			if len(parts) != 2 || !digestPattern.MatchString(parts[0]) {
				continue
			}
			exact := strings.TrimSuffix(strings.TrimPrefix(parts[1], "node-v"), suffix)
			if !nodeRelease.MatchString(exact) || parts[1] != "node-v"+exact+suffix {
				continue
			}
			if exact == version || (latest && strings.HasPrefix(exact, version+".")) {
				return Package{name, exact, "https://nodejs.org/dist/v" + exact + "/" + parts[1], parts[0]}, nil
			}
		}
	case "java":
		if !major.MatchString(version) {
			return pkg, ErrDistribution
		}
		if osName == "darwin" {
			osName = "mac"
		}
		if arch == "arm64" {
			arch = "aarch64"
		}
		endpoint := "https://api.adoptium.net/v3/assets/latest/" + version + "/hotspot?architecture=" + arch + "&image_type=jre&os=" + osName + "&vendor=eclipse"
		f, err := fetch(ctx, transport, endpoint)
		if err != nil {
			return pkg, err
		}
		defer f.Close()
		var items []struct {
			Binary struct {
				Package struct{ Link, Checksum string }
			}
			Version struct {
				OpenJDKVersion string `json:"openjdk_version"`
			}
		}
		if json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&items) != nil || len(items) == 0 {
			return pkg, ErrDistribution
		}
		item := items[0].Binary.Package
		u, err := url.Parse(item.Link)
		if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasPrefix(u.Path, "/adoptium/temurin"+version+"-binaries/releases/download/") || !digestPattern.MatchString(item.Checksum) {
			return pkg, ErrDistribution
		}
		file := filepath.Base(u.Path)
		if !strings.HasPrefix(file, "OpenJDK"+version+"U-jre_"+arch+"_"+osName+"_hotspot_") || !(strings.HasSuffix(file, ".tar.gz") || strings.HasSuffix(file, ".zip")) {
			return pkg, ErrDistribution
		}
		return Package{name, items[0].Version.OpenJDKVersion, item.Link, item.Checksum}, nil
	}
	return pkg, ErrDistribution
}

func projection(kind string) func(string, fs.FileMode) string {
	return func(name string, mode fs.FileMode) string {
		_, member, _ := strings.Cut(name, "/")
		if kind == "node" {
			switch member {
			case "bin/node", "include/node/node_version.h", "LICENSE":
				return member
			case "node.exe":
				return "bin/node.exe"
			}
			return ""
		}
		if runtime.GOOS == "darwin" {
			member, _ = strings.CutPrefix(member, "Contents/Home/")
		}
		if mode&os.ModeSymlink != 0 && strings.HasPrefix(member, "legal/") {
			return ""
		}
		return member
	}
}

// Install re-resolves the approved digest immediately before downloading.
// Callers cannot choose the URL and an existing installation is never replaced.
func Install(ctx context.Context, transport http.RoundTripper, dataDir, name, version, digest string) (Runtime, error) {
	var zero Runtime
	if !digestPattern.MatchString(digest) {
		return zero, ErrDistribution
	}
	if name == "node" && !nodeRelease.MatchString(version) {
		// Approval is pinned to the exact release returned by inspection.
		return zero, ErrDistribution
	}
	pkg, err := Resolve(ctx, transport, name, version)
	if err != nil {
		return zero, err
	}
	if pkg.Digest != digest {
		return zero, releases.ErrIntegrity
	}
	parent, err := filepath.Abs(filepath.Join(dataDir, "runtimes"))
	if err != nil {
		return zero, ErrStorage
	}
	if os.MkdirAll(parent, 0700) != nil {
		return zero, ErrStorage
	}
	if st, err := os.Lstat(parent); err != nil || !st.IsDir() {
		return zero, ErrStorage
	}
	// Return the same executable path as discovery, including when a data
	// directory uses a symlink or a Windows short name or case alias.
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return zero, ErrStorage
	}
	final := filepath.Join(parent, digest)
	if _, err = os.Lstat(final); err == nil {
		return zero, ErrInstalled
	} else if !os.IsNotExist(err) {
		return zero, ErrStorage
	}
	limits := releases.Limits{Download: 256 << 20, Expanded: 1 << 30, Files: 40000}
	if !capacity.Available(parent, limits.Download+limits.Expanded) {
		return zero, ErrStorage
	}
	stage, err := os.MkdirTemp(parent, ".runtime-")
	if err != nil {
		return zero, ErrStorage
	}
	defer os.RemoveAll(stage)
	archive, err := os.CreateTemp(parent, ".archive-")
	if err != nil {
		return zero, ErrStorage
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	stream, err := fetch(ctx, transport, pkg.URL)
	if err != nil {
		return zero, err
	}
	defer stream.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(hash, archive), io.LimitReader(stream, limits.Download+1))
	if err != nil || n > limits.Download || hex.EncodeToString(hash.Sum(nil)) != digest {
		return zero, releases.ErrIntegrity
	}
	if _, err = archive.Seek(0, 0); err != nil {
		return zero, ErrStorage
	}
	if err = releases.Extract(ctx, stage, pkg.URL, archive, n, limits, projection(pkg.Name)); err != nil {
		return zero, err
	}
	entries := discover([]string{filepath.Join(stage, "bin")})
	if len(entries) != 1 || entries[0].Name != pkg.Name || ctx.Err() != nil {
		return zero, ErrDistribution
	}
	if name == "node" {
		// Windows ZIPs may omit the C header used by local discovery.
		// Retain the exact verified version across rescans in that case.
		if entries[0].Version == "" {
			if err := os.WriteFile(filepath.Join(stage, ".neosco-node-version"), []byte(pkg.Version), 0600); err != nil {
				return zero, ErrStorage
			}
		} else if entries[0].Version != pkg.Version {
			return zero, releases.ErrIntegrity
		}
	}
	if name == "corretto" {
		expected, _, _ := strings.Cut(pkg.Version, "+")
		if entries[0].Version != expected {
			return zero, releases.ErrIntegrity
		}
	}
	if err = os.Rename(stage, final); err != nil {
		return zero, ErrStorage
	}
	item := entries[0]
	item.Path = filepath.Join(final, "bin", filepath.Base(item.Path))
	if item.Version == "" {
		item.Version = pkg.Version
	}
	return item, nil
}
