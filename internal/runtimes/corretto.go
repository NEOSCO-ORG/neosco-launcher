package runtimes

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const correttoHost = "https://corretto.aws"

var correttoBuild = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,4}){4}$`)

// Resolve only official JDK archives. The stable download alias redirects to
// a versioned path. Inspect that redirect without following it or accepting
// another origin, then pin the download to the exact archive shown for review.
func resolveCorretto(ctx context.Context, transport http.RoundTripper, version, osName, arch string) (Package, error) {
	var empty Package
	if version != "17" && version != "21" && version != "25" {
		return empty, ErrDistribution
	}
	if arch == "arm64" {
		arch = "aarch64"
	}
	platform, suffix := osName, "-"+osName+"-"+arch+".tar.gz"
	ext := ".tar.gz"
	switch osName {
	case "windows":
		if arch != "x64" {
			return empty, ErrDistribution
		}
		ext, suffix = ".zip", "-windows-x64-jdk.zip"
	case "darwin":
		platform, suffix = "macos", "-macosx-"+arch+".tar.gz"
	case "linux":
	default:
		return empty, ErrDistribution
	}
	alias := "amazon-corretto-" + version + "-" + arch + "-" + platform + "-jdk" + ext
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, correttoHost+"/downloads/latest/"+alias, nil)
	if err != nil {
		return empty, ErrDistribution
	}
	client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return empty, ErrDistribution
	}
	res.Body.Close()
	location, err := res.Location()
	if err != nil || res.StatusCode/100 != 3 {
		return empty, ErrDistribution
	}
	build, _, _ := strings.Cut(strings.TrimPrefix(location.Path, "/downloads/resources/"), "/")
	if !correttoBuild.MatchString(build) || !strings.HasPrefix(build, version+".") {
		return empty, ErrDistribution
	}
	archive := correttoHost + "/downloads/resources/" + build + "/amazon-corretto-" + build + suffix
	if location.String() != archive {
		return empty, ErrDistribution
	}
	f, err := fetch(ctx, transport, correttoHost+"/downloads/latest_sha256/"+alias)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 129))
	digest := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 128 || !digestPattern.MatchString(digest) {
		return empty, ErrDistribution
	}
	// Corretto's final numeric component is the build, not a Java patch.
	i := strings.LastIndexByte(build, '.')
	// JAVA_VERSION omits a zero patch (e.g. 25.0.5.0.10 is 25.0.5+10).
	release := strings.TrimSuffix(build[:i], ".0")
	return Package{"java", release + "+" + build[i+1:], archive, digest}, nil
}
