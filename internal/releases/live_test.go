package releases

import (
	"context"
	"os"
	"testing"
	"time"
)

// Live verification performs metadata GETs only. Keep credentials, repository
// names, service addresses and response bodies out of the test report.
func liveClient(t *testing.T) (context.Context, *Client, string) {
	t.Helper()
	base, token := os.Getenv("NEOSCO_LIVE_AK_URL"), os.Getenv("NEOSCO_LIVE_AK_TOKEN")
	expected := os.Getenv("NEOSCO_LIVE_AK_REPOSITORY")
	if base == "" && token == "" && expected == "" {
		t.Skip("read-only source not configured")
	}
	if base == "" || token == "" {
		t.Fatal("supply both a base URL and read token")
	}
	client, err := New(base, token, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)

	return ctx, client, expected
}

func TestLiveRepositoryScope(t *testing.T) {
	ctx, client, expected := liveClient(t)
	if expected == "" {
		t.Skip("expected repository not supplied")
	}
	repos, err := client.repositories(ctx)
	if err != nil {
		t.Fatal("repository listing", err)
	}
	t.Logf("repository count %d", len(repos))
	if len(repos) != 1 || repos[0] != expected {
		t.Fatal("unexpected repository scope")
	}
}

func TestLiveDiscovery(t *testing.T) {
	ctx, client, expected := liveClient(t)
	catalogs, err := client.Discover(ctx)
	if err != nil {
		t.Fatal("catalog discovery", err)
	}
	t.Logf("read %d catalogs", len(catalogs))
	if expected != "" && (len(catalogs) != 1 || catalogs[0].Repo != expected) {
		t.Fatal("unexpected catalog scope")
	}
	if len(catalogs) == 0 {
		t.Fatal("no readable release catalogs")
	}
	for _, catalog := range catalogs {
		for _, channel := range catalog.Channels {
			if _, err := client.Read(ctx, catalog.Repo, channel); err != nil {
				t.Fatal("channel metadata", err)
			}
		}
	}
}
