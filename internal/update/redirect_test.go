package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func respond(r *http.Request, status int, body []byte, location string) *http.Response {
	header := make(http.Header)
	if location != "" {
		header.Set("Location", location)
	}
	return &http.Response{
		StatusCode:    status,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       r,
	}
}

func TestDefaultGitHubReleaseRedirects(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("launcher artifact")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	manifest := manifestFor("0.3.0", sha, int64(len(payload)))
	manifest.Artifacts[0].Path = "linux/neosco-launcher"
	signedData := signed(public, private, manifest)
	artifactURL, err := ArtifactURL(DefaultMetadataURL, manifest.Artifacts[0])
	if err != nil {
		t.Fatal(err)
	}
	metadataTarget := "https://release-assets.githubusercontent.com/releases/update.json"
	artifactTarget := "https://objects.githubusercontent.com/releases/linux/neosco-launcher"
	var requested []string
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requested = append(requested, r.URL.String())
		switch r.URL.String() {
		case DefaultMetadataURL:
			return respond(r, http.StatusFound, nil, metadataTarget), nil
		case metadataTarget:
			return respond(r, http.StatusOK, signedData, ""), nil
		case artifactURL.String():
			return respond(r, http.StatusFound, nil, artifactTarget), nil
		case artifactTarget:
			return respond(r, http.StatusOK, payload, ""), nil
		default:
			return respond(r, http.StatusNotFound, nil, ""), nil
		}
	})
	fetched, err := FetchManifest(context.Background(), DefaultMetadataURL, public, transport)
	if err != nil || fetched.Version != "0.3.0" {
		t.Fatal("default GitHub metadata fetch", fetched, err)
	}
	dataDir := t.TempDir()
	staged, err := Download(context.Background(), DefaultMetadataURL, manifest.Artifacts[0], transport, dataDir)
	if err != nil {
		t.Fatal("default GitHub artifact download", err)
	}
	if err = VerifyFile(staged, int64(len(payload)), sha); err != nil {
		t.Fatal("downloaded artifact", err)
	}
	if len(requested) != 4 {
		t.Fatal("unexpected redirect sequence", requested)
	}
}

func TestDefaultGitHubRedirectPolicyRejectsUnsafeTargets(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("binary")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	manifest := manifestFor("0.3.0", sha, int64(len(payload)))
	signedData := signed(public, private, manifest)
	policy := redirectPolicy(DefaultMetadataURL)
	first, _ := http.NewRequest("GET", DefaultMetadataURL, nil)
	for _, tc := range []struct {
		name     string
		location string
		via      int
	}{
		{"evil host", "https://evil.example.test/update.json", 1},
		{"lookalike host", "https://github.com.evil.example.test/update.json", 1},
		{"downgrade", "http://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json", 1},
		{"too many", "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json", 5},
	} {
		next, _ := http.NewRequest("GET", tc.location, nil)
		via := []*http.Request{first}
		for i := 1; i < tc.via; i++ {
			via = append(via, first)
		}
		if err := policy(next, via); !errors.Is(err, ErrRedirect) {
			t.Fatal("unsafe redirect accepted", tc.name, err)
		}
	}
	// A custom metadata URL keeps redirects disabled even toward GitHub.
	custom := "https://updates.example.test/update.json"
	next, _ := http.NewRequest("GET", "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/update.json", nil)
	if err := redirectPolicy(custom)(next, []*http.Request{first}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatal("custom source allowed redirect", err)
	}

	// A 302 response from an allowed host to an unsafe location fails.
	badTarget := "https://evil.example.test/update.json"
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), "https://github.com/NEOSCO-ORG/neosco-launcher/releases/latest/download/") {
			return respond(r, http.StatusFound, nil, badTarget), nil
		}
		return respond(r, http.StatusOK, signedData, ""), nil
	})
	if _, err = FetchManifest(context.Background(), DefaultMetadataURL, public, transport); !errors.Is(err, ErrRedirect) {
		t.Fatal("unsafe redirect accepted during fetch", err)
	}
	if _, err = Download(context.Background(), DefaultMetadataURL, manifest.Artifacts[0], transport, t.TempDir()); !errors.Is(err, ErrRedirect) {
		t.Fatal("unsafe redirect accepted during download", err)
	}
}

func TestGitHubRedirectHostAllowlist(t *testing.T) {
	for _, host := range []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"} {
		req, _ := http.NewRequest("GET", "https://"+host+"/x", nil)
		if err := safeGitHubRedirect(req, nil); err != nil {
			t.Fatal("allowed host rejected", host, err)
		}
	}
	for _, raw := range []string{"http://github.com/x", "https://attacker.test/x", "https://raw.githubusercontent.com/x"} {
		req, _ := http.NewRequest("GET", raw, nil)
		if err := safeGitHubRedirect(req, nil); !errors.Is(err, ErrRedirect) {
			t.Fatal("unsafe redirect target accepted", raw, err)
		}
	}
	if !strings.HasPrefix(DefaultMetadataURL, "https://github.com/NEOSCO-ORG/neosco-launcher/releases/") || !githubReleaseSource(DefaultMetadataURL) {
		t.Fatal("default metadata URL outside repository release path")
	}
	if githubReleaseSource("https://github.com/OTHER/neosco-launcher/releases/latest/download/update.json") {
		t.Fatal("other repository allowed GitHub redirects")
	}
}

func TestMetadataFailuresAndRetry(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := signed(public, private, manifestFor("0.3.0", strings.Repeat("a", 64), 12))
	for _, test := range []struct {
		name  string
		first int
		err   error
		want  string
		calls int
	}{
		{"temporary", 502, nil, "", 2},
		{"rate limited", 429, nil, "HTTP 429", 1},
		{"not found", 404, nil, "HTTP 404", 1},
		{"timeout", 0, context.DeadlineExceeded, "timed out", 2},
		{"dns", 0, &net.DNSError{Name: "private", IsNotFound: true}, "DNS lookup failed", 1},
		{"certificate", 0, &tls.CertificateVerificationError{Err: errors.New("private")}, "TLS certificate", 1},
		{"service unavailable", 503, nil, "HTTP 503", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if test.err != nil {
					return nil, test.err
				}
				if calls == 1 {
					res := respond(r, test.first, []byte("private"), "")
					if test.first == 503 {
						res.Header.Set("Retry-After", "60")
					}
					return res, nil
				}
				return respond(r, 200, body, ""), nil
			})
			got, err := Check(t.Context(), "0.1.0", DefaultMetadataURL, public, transport, time.Now())
			if calls != test.calls || strings.Contains(got.Error, "private") ||
				(test.want == "" && (err != nil || !got.Available)) ||
				(test.want != "" && (!errors.Is(err, ErrConnect) || !strings.Contains(got.Error, test.want))) {
				t.Fatalf("calls %d, error %v, result %+v", calls, err, got)
			}
		})
	}
}
